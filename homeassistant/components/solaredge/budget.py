"""SolarEdge API allowance shared by the entries of one application."""

import asyncio
from datetime import datetime, timedelta
import time
from typing import Any

from aiosolaredge.v2 import RateLimitError

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store
from homeassistant.util.hass_dict import HassKey

from .const import DOMAIN

STORAGE_VERSION = 1
SAVE_DELAY = 60
REQUEST_WINDOW = timedelta(days=31)

DATA_BUDGETS: HassKey[dict[str, SolarEdgeBudget]] = HassKey(f"{DOMAIN}_budgets")
DATA_BUDGET_LOCK: HassKey[asyncio.Lock] = HassKey(f"{DOMAIN}_budget_lock")


class BudgetBlockedError(RateLimitError):
    """A request was not sent because SolarEdge's limit has not reset yet."""


def seconds_until_month_reset(now: datetime) -> float:
    """Return the seconds until the next calendar month starts in now's zone."""
    first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    reset = (first + timedelta(days=32)).replace(day=1)
    return (reset - now).total_seconds()


class SolarEdgeBudget:
    """Requests and the provider's limit, kept across restarts.

    Credits belong to the SolarEdge application, so every entry using the
    same application credential shares one budget.
    """

    def __init__(self, hass: HomeAssistant, auth_domain: str) -> None:
        """Initialize the budget."""
        self._store: Store[dict[str, Any]] = Store(
            hass, STORAGE_VERSION, f"{DOMAIN}.budget.{auth_domain}"
        )
        self._requests: list[float] = []
        self._blocked_until = 0.0
        self._monthly = False

    async def async_load(self) -> None:
        """Load the stored budget."""
        if data := await self._store.async_load():
            self._requests = data["requests"]
            self._blocked_until = data["blocked_until"]
            self._monthly = data["monthly"]
        self._prune(time.time())

    def _data(self) -> dict[str, Any]:
        return {
            "requests": self._requests,
            "blocked_until": self._blocked_until,
            "monthly": self._monthly,
        }

    def _prune(self, now: float) -> None:
        cutoff = now - REQUEST_WINDOW.total_seconds()
        self._requests = [stamp for stamp in self._requests if stamp > cutoff]

    def blocked_for(self) -> float | None:
        """Return the seconds until requests may be sent again, if blocked."""
        if (remaining := self._blocked_until - time.time()) > 0:
            return remaining
        return None

    def raise_if_blocked(self) -> None:
        """Raise instead of sending a request SolarEdge would reject."""
        if (remaining := self.blocked_for()) is not None:
            raise BudgetBlockedError(remaining, self._monthly)

    def record_request(self) -> None:
        """Count a request that is about to be sent."""
        now = time.time()
        self._prune(now)
        self._requests.append(now)
        self._store.async_delay_save(self._data, SAVE_DELAY)

    def record_rate_limit(self, err: RateLimitError, now: datetime) -> None:
        """Pause every entry of the application until the limit resets."""
        if isinstance(err, BudgetBlockedError):
            return
        if err.retry_after is not None:
            wait = err.retry_after
        elif err.monthly_exhausted:
            # SolarEdge may not say when the monthly allowance resets.
            wait = seconds_until_month_reset(now)
        else:
            return
        until = time.time() + wait
        if until > self._blocked_until:
            self._blocked_until = until
            self._monthly = err.monthly_exhausted
        self._store.async_delay_save(self._data, 0)

    @property
    def requests_in_window(self) -> int:
        """Return the requests counted over the last 31 days."""
        self._prune(time.time())
        return len(self._requests)


async def async_get_budget(hass: HomeAssistant, auth_domain: str) -> SolarEdgeBudget:
    """Return the loaded budget of an application credential."""
    budgets = hass.data.setdefault(DATA_BUDGETS, {})
    if (budget := budgets.get(auth_domain)) is not None:
        return budget
    async with hass.data.setdefault(DATA_BUDGET_LOCK, asyncio.Lock()):
        if (budget := budgets.get(auth_domain)) is None:
            budget = SolarEdgeBudget(hass, auth_domain)
            await budget.async_load()
            budgets[auth_domain] = budget
    return budget
