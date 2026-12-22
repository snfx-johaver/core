"""Application credentials for SolarEdge."""

from http import HTTPStatus
import time
from typing import Any, override

from aiohttp import ClientResponseError, web
from aiosolaredge.v2 import (
    AUTHORIZE_URL,
    SCOPE,
    TOKEN_URL,
    RateLimitError,
    SolarEdgeV2Error,
    async_request_token,
)

from homeassistant.components.application_credentials import (
    AuthImplementation,
    AuthorizationServer,
    ClientCredential,
)
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import UnknownFlow
from homeassistant.exceptions import OAuth2TokenRequestConnectionError
from homeassistant.helpers import config_entry_oauth2_flow, http, oauth2
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.config_entry_oauth2_flow import _decode_jwt, _encode_jwt
from homeassistant.helpers.network import NoURLAvailableError
from homeassistant.util import dt as dt_util
from homeassistant.util.hass_dict import HassKey

from .budget import async_get_budget
from .const import DOMAIN, OAUTH2_CALLBACK_PATH

# SolarEdge Connect drops state but echoes external_id with code and site_id.
STATE_LIFETIME = 600

DATA_CALLBACK_REGISTERED: HassKey[bool] = HassKey(f"{DOMAIN}_oauth_callback_registered")


def _redirect_uri(hass: HomeAssistant) -> str:
    """Return the provider-specific redirect URI."""
    if hass.config.external_url:
        return f"{hass.config.external_url.rstrip('/')}{OAUTH2_CALLBACK_PATH}"
    if (req := http.current_request.get()) is not None and (
        ha_host := req.headers.get(config_entry_oauth2_flow.HEADER_FRONTEND_BASE)
    ):
        return f"{ha_host.rstrip('/')}{OAUTH2_CALLBACK_PATH}"
    raise NoURLAvailableError


class SolarEdgeOAuth2CallbackView(http.HomeAssistantView):
    """Resume the flow named by the signed external_id SolarEdge echoes."""

    requires_auth = False
    url = OAUTH2_CALLBACK_PATH
    name = "api:solaredge:oauth:callback"

    async def get(self, request: web.Request) -> web.Response:
        """Receive an authorization code."""
        query = request.query
        encoded = query.get("external_id") or query.get("state")
        if (
            not encoded
            or ("code" in query) == ("error" in query)
            or query.get("state", encoded) != encoded
        ):
            return web.Response(
                text="Invalid SolarEdge authorization callback",
                status=HTTPStatus.BAD_REQUEST,
            )

        hass = request.app[http.KEY_HASS]
        if (state := _decode_jwt(hass, encoded)) is None:
            return web.Response(
                text="Invalid or expired SolarEdge authorization",
                status=HTTPStatus.BAD_REQUEST,
            )

        user_input: dict[str, Any] = {"state": state}
        if "code" in query:
            user_input["code"] = query["code"]
        else:
            user_input["error"] = query["error"]
        try:
            await hass.config_entries.flow.async_configure(
                flow_id=state["flow_id"], user_input=user_input
            )
        except UnknownFlow:
            return web.Response(
                text="SolarEdge authorization flow expired",
                status=HTTPStatus.BAD_REQUEST,
            )
        return web.Response(
            headers={"content-type": "text/html"},
            text="<script>window.close()</script>",
        )


class SolarEdgeOAuth2Implementation(AuthImplementation):
    """SolarEdge OAuth implementation with PKCE and JSON token requests."""

    def __init__(
        self,
        hass: HomeAssistant,
        auth_domain: str,
        credential: ClientCredential,
        authorization_server: AuthorizationServer,
    ) -> None:
        """Initialize the OAuth implementation."""
        super().__init__(hass, auth_domain, credential, authorization_server)
        self._code_verifiers: dict[str, str] = {}

    @property
    @override
    def redirect_uri(self) -> str:
        """Return the provider-specific redirect URI."""
        return _redirect_uri(self.hass)

    @property
    @override
    def extra_authorize_data(self) -> dict[str, Any]:
        """Return extra authorization parameters."""
        return {"scope": SCOPE, "access_duration": "24"}

    @override
    async def async_generate_authorize_url(self, flow_id: str) -> str:
        """Generate an authorization URL with PKCE and a signed external_id."""
        code_verifier = oauth2.generate_code_verifier(128)
        self._code_verifiers[flow_id] = code_verifier
        redirect_uri = self.redirect_uri
        state = _encode_jwt(
            self.hass,
            {
                "flow_id": flow_id,
                "redirect_uri": redirect_uri,
                "exp": int(time.time()) + STATE_LIFETIME,
            },
        )
        return oauth2.build_authorize_url(
            self.authorize_url,
            client_id=self.client_id,
            redirect_uri=redirect_uri,
            state=state,
            extra={
                **self.extra_authorize_data,
                "external_id": state,
                "code_challenge": oauth2.compute_code_challenge(code_verifier),
                "code_challenge_method": "S256",
            },
        )

    @override
    async def async_resolve_external_data(
        self, external_data: dict[str, Any]
    ) -> dict[str, Any]:
        """Exchange the code with the verifier of the flow that started it."""
        state = external_data["state"]
        return await self._token_request(
            {
                "grant_type": "authorization_code",
                "code": external_data["code"],
                "redirect_uri": state["redirect_uri"],
                "code_verifier": self._code_verifiers.pop(state["flow_id"]),
            }
        )

    @override
    async def _token_request(self, data: dict[str, Any]) -> dict[str, Any]:
        """Make a token request through the library."""
        budget = await async_get_budget(self.hass, self.domain)
        if budget.blocked_for() is not None:
            raise OAuth2TokenRequestConnectionError(domain=self.service_domain)
        budget.record_request()
        try:
            return await async_request_token(
                async_get_clientsession(self.hass),
                {
                    **data,
                    "client_id": self.client_id,
                    "client_secret": self.client_secret,
                },
            )
        except SolarEdgeV2Error as err:
            if isinstance(err, RateLimitError):
                budget.record_rate_limit(err, dt_util.now())
            if (
                err.request_info is None
                or err.http_status is None
                or err.http_status < HTTPStatus.BAD_REQUEST
            ):
                # No response, or a successful status with an unusable body.
                raise OAuth2TokenRequestConnectionError(
                    domain=self.service_domain
                ) from err
            # Home Assistant maps the status: 4xx starts reauthentication,
            # 429 and 5xx are retried.
            oauth2.raise_mapped_token_error(
                ClientResponseError(err.request_info, (), status=err.http_status),
                self.service_domain,
            )


async def async_get_auth_implementation(
    hass: HomeAssistant,
    auth_domain: str,
    credential: ClientCredential,
) -> config_entry_oauth2_flow.AbstractOAuth2Implementation:
    """Return the SolarEdge OAuth implementation."""
    if not hass.data.get(DATA_CALLBACK_REGISTERED):
        hass.http.register_view(SolarEdgeOAuth2CallbackView())
        hass.data[DATA_CALLBACK_REGISTERED] = True
    return SolarEdgeOAuth2Implementation(
        hass,
        auth_domain,
        credential,
        AuthorizationServer(
            authorize_url=AUTHORIZE_URL,
            token_url=TOKEN_URL,
        ),
    )


async def async_get_description_placeholders(hass: HomeAssistant) -> dict[str, str]:
    """Return application credential description placeholders."""
    redirect_url = (
        f"{hass.config.external_url.rstrip('/')}{OAUTH2_CALLBACK_PATH}"
        if hass.config.external_url
        else f"https://YOUR_DOMAIN:PORT{OAUTH2_CALLBACK_PATH}"
    )
    return {
        "developer_console_url": "https://developer.solaredge.com/",
        "redirect_url": redirect_url,
    }
