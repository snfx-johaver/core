"""Tests for the SolarEdge config flow."""

from datetime import timedelta
from http import HTTPStatus
from typing import Any
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from aiohttp import ClientError, ClientResponseError
from aiosolaredge.v2 import (
    AUTHORIZE_URL as OAUTH2_AUTHORIZE,
    AuthenticationError,
    PermissionDeniedError,
    RateLimitError,
    Site,
    SolarEdgeV2 as SolarEdgeV2Client,
    SolarEdgeV2ConnectionError,
    SolarEdgeV2Error,
)
from freezegun.api import FrozenDateTimeFactory
import multidict
import pytest
from pytest_homeassistant.common import MockConfigEntry
from pytest_homeassistant.test_util.aiohttp import AiohttpClientMocker
from pytest_homeassistant.typing import ClientSessionGenerator
from yarl import URL

from homeassistant.components.recorder import Recorder
from homeassistant.components.solaredge.application_credentials import (
    async_get_description_placeholders,
)
from homeassistant.components.solaredge.budget import async_get_budget
from homeassistant.components.solaredge.const import (
    CONF_SECTION_WEB_AUTH,
    CONF_SITE_ID,
    DOMAIN,
    OAUTH2_CALLBACK_PATH,
)
from homeassistant.config_entries import (
    SOURCE_REAUTH,
    SOURCE_USER,
    ConfigEntryDisabler,
    ConfigFlowResult,
)
from homeassistant.const import CONF_API_KEY, CONF_PASSWORD, CONF_TOKEN, CONF_USERNAME
from homeassistant.core import HomeAssistant
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import config_entry_oauth2_flow, oauth2
from homeassistant.util import dt as dt_util

from .conftest import SITE_ID, TOKEN


async def _callback(
    hass_client_no_auth: ClientSessionGenerator, authorize_url: str, **params: str
) -> int:
    """Send SolarEdge's redirect, which echoes external_id but not state."""
    client = await hass_client_no_auth()
    external_id = URL(authorize_url).query["external_id"]
    response = await client.get(
        OAUTH2_CALLBACK_PATH,
        params={"site_id": SITE_ID, "external_id": external_id, **params},
    )
    return response.status


async def _complete_oauth(
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    flow_id: str,
    authorize_url: str,
) -> ConfigFlowResult:
    """Complete the external OAuth callback."""
    query = URL(authorize_url).query
    assert authorize_url.startswith(f"{OAUTH2_AUTHORIZE}?")
    assert query["scope"] == "SITE_DATA DEVICE_DATA"
    assert query["access_duration"] == "24"
    assert query["code_challenge_method"] == "S256"
    assert query["external_id"] == query["state"]
    assert await _callback(hass_client_no_auth, authorize_url, code="code") == 200
    with patch(
        "homeassistant.components.solaredge.application_credentials.async_request_token",
        return_value={**TOKEN, "token_type": "Bearer"},
    ) as request_token:
        result = await hass.config_entries.flow.async_configure(flow_id)
    sent = request_token.call_args.args[1]
    assert sent["grant_type"] == "authorization_code"
    assert sent["code"] == "code"
    assert sent["redirect_uri"] == query["redirect_uri"]
    challenge = oauth2.compute_code_challenge(sent["code_verifier"])
    assert challenge == query["code_challenge"]
    return result


@pytest.fixture
def current_request_with_trailing_slash(current_request: MagicMock) -> None:
    """Mock the frontend base URL with a trailing slash."""
    headers = multidict.CIMultiDict(current_request.get.return_value.headers)
    headers[config_entry_oauth2_flow.HEADER_FRONTEND_BASE] = "https://example.com/"
    current_request.get.return_value = current_request.get.return_value.clone(
        headers=headers
    )


@pytest.mark.usefixtures("current_request_with_trailing_slash")
async def test_redirect_uri_normalizes_trailing_slash(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    setup_credentials: None,
) -> None:
    """Test the provider redirect URI does not contain a double slash."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )

    assert result["type"] is FlowResultType.EXTERNAL_STEP
    assert URL(result["url"]).query["redirect_uri"] == (
        "https://example.com/api/solaredge/oauth/callback"
    )


async def test_redirect_uri_uses_external_url(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    setup_credentials: None,
) -> None:
    """Test the configured external URL is preferred for the redirect URI."""
    hass.config.external_url = "https://ha.example.org/"
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"implementation": DOMAIN}
    )

    assert result["type"] is FlowResultType.EXTERNAL_STEP
    assert URL(result["url"]).query["redirect_uri"] == (
        "https://ha.example.org/api/solaredge/oauth/callback"
    )


async def test_external_url_placeholder_normalizes_trailing_slash(
    hass: HomeAssistant,
) -> None:
    """Test the documented callback URL does not contain a double slash."""
    hass.config.external_url = "https://example.com/"

    placeholders = await async_get_description_placeholders(hass)

    assert placeholders["redirect_url"] == (
        "https://example.com/api/solaredge/oauth/callback"
    )


@pytest.mark.usefixtures("current_request_with_host")
async def test_full_flow(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    mock_setup_entry: AsyncMock,
    solaredge_client: AsyncMock,
) -> None:
    """Test OAuth setup."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    assert result["type"] is FlowResultType.FORM

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    assert result["type"] is FlowResultType.EXTERNAL_STEP

    result = await _complete_oauth(
        hass,
        hass_client_no_auth,
        aioclient_mock,
        result["flow_id"],
        result["url"],
    )
    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"].unique_id == SITE_ID
    assert result["result"].data[CONF_SITE_ID] == SITE_ID
    assert result["result"].data[CONF_TOKEN]["refresh_token"] == "refresh-token"


async def test_duplicate_legacy_site_is_rejected(
    recorder_mock: Recorder, hass: HomeAssistant
) -> None:
    """Test an unmigrated disabled entry still blocks a duplicate site."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="SolarEdge",
        unique_id=None,
        data={CONF_SITE_ID: SITE_ID, CONF_API_KEY: "retired-api-key"},
        version=1,
        disabled_by=ConfigEntryDisabler.USER,
    )
    entry.add_to_hass(hass)

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


@pytest.mark.parametrize(
    ("error", "flow_error"),
    [
        pytest.param(
            ClientResponseError(Mock(), (), status=HTTPStatus.UNAUTHORIZED),
            "invalid_auth",
            id="invalid-auth",
        ),
        pytest.param(
            ClientResponseError(Mock(), (), status=HTTPStatus.INTERNAL_SERVER_ERROR),
            "cannot_connect",
            id="response-error",
        ),
        pytest.param(ClientError(), "cannot_connect", id="connection-error"),
    ],
)
@pytest.mark.usefixtures("current_request_with_host")
async def test_user_web_auth_errors(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    mock_setup_entry: AsyncMock,
    solaredge_client: AsyncMock,
    solaredge_web_api: AsyncMock,
    error: Exception,
    flow_error: str,
) -> None:
    """Test errors while validating optional web credentials."""
    solaredge_web_api.async_get_equipment.side_effect = error

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SITE_ID: SITE_ID,
            CONF_SECTION_WEB_AUTH: {
                CONF_USERNAME: "user",
                CONF_PASSWORD: "password",
            },
        },
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": flow_error}

    solaredge_web_api.async_get_equipment.side_effect = None
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SITE_ID: SITE_ID,
            CONF_SECTION_WEB_AUTH: {
                CONF_USERNAME: "user",
                CONF_PASSWORD: "password",
            },
        },
    )
    result = await _complete_oauth(
        hass,
        hass_client_no_auth,
        aioclient_mock,
        result["flow_id"],
        result["url"],
    )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"].unique_id == SITE_ID


@pytest.mark.usefixtures("current_request_with_host")
async def test_user_web_auth_is_preserved(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    setup_credentials: None,
    solaredge_web_api: AsyncMock,
) -> None:
    """Test valid optional web credentials are preserved for entry creation."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SITE_ID: SITE_ID,
            CONF_SECTION_WEB_AUTH: {
                CONF_USERNAME: "user",
                CONF_PASSWORD: "password",
            },
        },
    )

    assert result["type"] is FlowResultType.EXTERNAL_STEP
    solaredge_web_api.async_get_equipment.assert_awaited_once()


@pytest.mark.usefixtures("current_request_with_host")
async def test_site_not_active(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    mock_setup_entry: AsyncMock,
    solaredge_client: AsyncMock,
) -> None:
    """Test an inactive site is rejected."""
    solaredge_client.site.return_value = Site.from_api(
        {"activationStatus": "Disabled", "name": "Home"}
    )
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    result = await _complete_oauth(
        hass,
        hass_client_no_auth,
        aioclient_mock,
        result["flow_id"],
        result["url"],
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "site_not_active"


@pytest.mark.usefixtures("current_request_with_host")
async def test_oauth_uses_access_token_for_site_validation(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    mock_setup_entry: AsyncMock,
) -> None:
    """Test the OAuth access token is used to validate the selected site."""
    tokens: list[str] = []

    async def site(client: SolarEdgeV2Client, site_id: str) -> Site:
        tokens.append(await client._auth.async_get_access_token())
        return Site.from_api({"siteId": int(site_id), "activationStatus": "Active"})

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    with patch.object(SolarEdgeV2Client, "site", autospec=True, side_effect=site):
        result = await _complete_oauth(
            hass,
            hass_client_no_auth,
            aioclient_mock,
            result["flow_id"],
            result["url"],
        )

    assert result["type"] is FlowResultType.CREATE_ENTRY
    assert result["result"].unique_id == SITE_ID
    assert tokens == [TOKEN["access_token"]]


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        pytest.param(AuthenticationError(), "oauth_unauthorized", id="unauthorized"),
        pytest.param(PermissionDeniedError(), "oauth_unauthorized", id="forbidden"),
        pytest.param(
            SolarEdgeV2Error(http_status=404), "cannot_connect", id="site-not-found"
        ),
        pytest.param(RateLimitError(60.0, False), "rate_limit", id="rate-limit"),
        pytest.param(
            RateLimitError(None, True),
            "monthly_credit_limit",
            id="monthly-credit-limit",
        ),
        pytest.param(SolarEdgeV2ConnectionError(), "cannot_connect", id="api-error"),
        pytest.param(ValueError(), "cannot_connect", id="invalid-site-id"),
    ],
)
@pytest.mark.usefixtures("current_request_with_host")
async def test_oauth_site_validation_errors(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    mock_setup_entry: AsyncMock,
    solaredge_client: AsyncMock,
    error: Exception,
    reason: str,
) -> None:
    """Test OAuth site validation errors abort setup."""
    solaredge_client.site.side_effect = error
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    result = await _complete_oauth(
        hass,
        hass_client_no_auth,
        aioclient_mock,
        result["flow_id"],
        result["url"],
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == reason


@pytest.mark.parametrize(
    "params",
    [
        pytest.param({"code": "code", "external_id": "forged"}, id="unsigned"),
        pytest.param({"code": "code", "state": "other"}, id="state-mismatch"),
        pytest.param({"code": "code", "error": "access_denied"}, id="code-and-error"),
        pytest.param({}, id="no-code-or-error"),
    ],
)
@pytest.mark.usefixtures("current_request_with_host")
async def test_invalid_callback_is_rejected(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    setup_credentials: None,
    params: dict[str, str],
) -> None:
    """Test a callback without this flow's signed external_id is rejected."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )

    assert await _callback(hass_client_no_auth, result["url"], **params) == 400
    assert hass.config_entries.flow.async_get(result["flow_id"])["step_id"] == "auth"


@pytest.mark.usefixtures("current_request_with_host")
async def test_callback_without_external_id_is_rejected(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    setup_credentials: None,
) -> None:
    """Test a callback that names no flow is rejected."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    client = await hass_client_no_auth()
    response = await client.get(
        OAUTH2_CALLBACK_PATH, params={"code": "code", "site_id": SITE_ID}
    )
    assert response.status == 400
    assert hass.config_entries.flow.async_get(result["flow_id"])["step_id"] == "auth"


@pytest.mark.usefixtures("current_request_with_host")
async def test_expired_callback_is_rejected(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    freezer: FrozenDateTimeFactory,
    setup_credentials: None,
) -> None:
    """Test the signed external_id expires."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    freezer.tick(timedelta(minutes=11))

    assert await _callback(hass_client_no_auth, result["url"], code="code") == 400


@pytest.mark.usefixtures("current_request_with_host")
async def test_callback_for_finished_flow_is_rejected(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    setup_credentials: None,
) -> None:
    """Test a replayed callback cannot resume a flow that has gone."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    hass.config_entries.flow.async_abort(result["flow_id"])

    assert await _callback(hass_client_no_auth, result["url"], code="code") == 400


@pytest.mark.usefixtures("current_request_with_host")
async def test_rejected_code_aborts_flow(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    setup_credentials: None,
) -> None:
    """Test a code SolarEdge rejects aborts the flow."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    assert await _callback(hass_client_no_auth, result["url"], code="invalid") == 200

    with patch(
        "homeassistant.components.solaredge.application_credentials.async_request_token",
        side_effect=AuthenticationError(
            "SolarEdge authentication rejected",
            http_status=400,
            request_info=Mock(real_url=URL("https://example.invalid")),
        ),
    ):
        result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "oauth_unauthorized"


@pytest.mark.usefixtures("current_request_with_host")
async def test_authorization_rejection_aborts_flow(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    setup_credentials: None,
) -> None:
    """Test a provider rejection aborts the flow."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    assert (
        await _callback(hass_client_no_auth, result["url"], error="access_denied")
        == 200
    )

    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "user_rejected_authorize"


async def test_no_url_available(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    setup_credentials: None,
) -> None:
    """Test setup explains that SolarEdge needs a reachable redirect URL."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"implementation": DOMAIN}
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_url_available"


@pytest.mark.usefixtures("current_request_with_host")
async def test_token_request_refused_while_rate_limited(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    setup_credentials: None,
) -> None:
    """Test no token request is sent while SolarEdge's limit has not reset."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    assert await _callback(hass_client_no_auth, result["url"], code="code") == 200
    budget = await async_get_budget(hass, DOMAIN)
    budget.record_rate_limit(RateLimitError(3600, False), dt_util.now())

    with patch(
        "homeassistant.components.solaredge.application_credentials.async_request_token",
    ) as request_token:
        result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "oauth_failed"
    request_token.assert_not_called()


@pytest.mark.usefixtures("current_request_with_host")
async def test_site_request_refused_while_rate_limited(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
) -> None:
    """Test the site check is not sent once SolarEdge has rate limited."""
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    assert await _callback(hass_client_no_auth, result["url"], code="code") == 200
    budget = await async_get_budget(hass, DOMAIN)

    async def token(*args: Any) -> dict[str, Any]:
        budget.record_rate_limit(RateLimitError(3600, False), dt_util.now())
        return {**TOKEN, "token_type": "Bearer"}

    with patch(
        "homeassistant.components.solaredge.application_credentials.async_request_token",
        side_effect=token,
    ):
        result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "rate_limit"
    assert aioclient_mock.call_count == 0


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        pytest.param(RateLimitError(3600, False), "rate_limit", id="rate-limit"),
        pytest.param(
            RateLimitError(None, True),
            "monthly_credit_limit",
            id="monthly-credit-limit",
        ),
    ],
)
@pytest.mark.usefixtures("current_request_with_host")
async def test_site_validation_rate_limit_blocks_later_flows(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    solaredge_client: AsyncMock,
    error: RateLimitError,
    reason: str,
) -> None:
    """Test a limit hit while validating the site holds back the next flow."""
    solaredge_client.site.side_effect = error
    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    result = await _complete_oauth(
        hass,
        hass_client_no_auth,
        aioclient_mock,
        result["flow_id"],
        result["url"],
    )
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == reason
    assert (await async_get_budget(hass, DOMAIN)).blocked_for() is not None

    result = await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_USER}
    )
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {CONF_SITE_ID: SITE_ID}
    )
    assert await _callback(hass_client_no_auth, result["url"], code="code") == 200
    with patch(
        "homeassistant.components.solaredge.application_credentials.async_request_token",
    ) as request_token:
        result = await hass.config_entries.flow.async_configure(result["flow_id"])

    assert result["type"] is FlowResultType.ABORT
    request_token.assert_not_called()
    solaredge_client.site.assert_awaited_once()


@pytest.mark.usefixtures("current_request_with_host")
async def test_reauth_migrates_api_key_entry(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    hass_client_no_auth: ClientSessionGenerator,
    aioclient_mock: AiohttpClientMocker,
    setup_credentials: None,
    mock_setup_entry: AsyncMock,
    solaredge_client: AsyncMock,
) -> None:
    """Test OAuth reauth removes the retired API key and keeps the site ID."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="SolarEdge",
        unique_id=SITE_ID,
        data={CONF_SITE_ID: SITE_ID, CONF_API_KEY: "retired-api-key"},
        version=2,
    )
    entry.add_to_hass(hass)

    result = await entry.start_reauth_flow(hass)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "reauth_confirm"

    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.EXTERNAL_STEP
    result = await _complete_oauth(
        hass,
        hass_client_no_auth,
        aioclient_mock,
        result["flow_id"],
        result["url"],
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reauth_successful"
    assert CONF_API_KEY not in entry.data
    assert entry.data[CONF_SITE_ID] == SITE_ID
    assert entry.data[CONF_TOKEN]["refresh_token"] == "refresh-token"


async def test_reconfigure_keeps_oauth_token(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    mock_setup_entry: AsyncMock,
) -> None:
    """Test reconfigure does not replace OAuth data."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="SolarEdge",
        unique_id=SITE_ID,
        data={
            CONF_SITE_ID: SITE_ID,
            "auth_implementation": DOMAIN,
            CONF_TOKEN: TOKEN,
        },
        version=2,
    )
    entry.add_to_hass(hass)
    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_TOKEN] == TOKEN


async def test_reconfigure_keeps_only_legacy_auth(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    solaredge_web_api: AsyncMock,
) -> None:
    """Test legacy web credentials cannot be removed before OAuth migration."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="SolarEdge",
        unique_id=SITE_ID,
        data={
            CONF_SITE_ID: SITE_ID,
            CONF_USERNAME: "user",
            CONF_PASSWORD: "password",
        },
        version=2,
    )
    entry.add_to_hass(hass)

    result = await entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {})

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "auth_missing"}
    assert entry.data[CONF_USERNAME] == "user"

    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SECTION_WEB_AUTH: {
                CONF_USERNAME: "new-user",
                CONF_PASSWORD: "new-password",
            }
        },
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"
    assert entry.data[CONF_USERNAME] == "new-user"


async def test_reconfigure_web_auth_error(
    recorder_mock: Recorder,
    hass: HomeAssistant,
    solaredge_web_api: AsyncMock,
    mock_config_entry: MockConfigEntry,
) -> None:
    """Test invalid optional web credentials do not update the entry."""
    solaredge_web_api.async_get_equipment.side_effect = ClientResponseError(
        Mock(), (), status=HTTPStatus.UNAUTHORIZED
    )
    mock_config_entry.add_to_hass(hass)

    result = await mock_config_entry.start_reconfigure_flow(hass)
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SECTION_WEB_AUTH: {
                CONF_USERNAME: "user",
                CONF_PASSWORD: "password",
            }
        },
    )

    assert result["type"] is FlowResultType.FORM
    assert result["errors"] == {"base": "invalid_auth"}
    assert CONF_USERNAME not in mock_config_entry.data

    solaredge_web_api.async_get_equipment.side_effect = None
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"],
        {
            CONF_SECTION_WEB_AUTH: {
                CONF_USERNAME: "user",
                CONF_PASSWORD: "password",
            }
        },
    )

    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "reconfigure_successful"


async def test_migration_starts_reauth(
    recorder_mock: Recorder,
    hass: HomeAssistant,
) -> None:
    """Test a V1 API-key entry is migrated and requests OAuth reauth."""
    entry = MockConfigEntry(
        domain=DOMAIN,
        title="SolarEdge",
        unique_id=None,
        data={CONF_SITE_ID: SITE_ID, CONF_API_KEY: "retired-api-key"},
        version=1,
    )
    entry.add_to_hass(hass)

    await hass.config_entries.async_setup(entry.entry_id)
    await hass.async_block_till_done()

    assert entry.version == 2
    assert entry.unique_id == SITE_ID
    flows = hass.config_entries.flow.async_progress_by_handler(DOMAIN)
    assert len(flows) == 1
    assert flows[0]["context"]["source"] == SOURCE_REAUTH
