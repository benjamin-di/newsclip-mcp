"""Hosted read routing without changing the requester's identity or whole user scope."""

from __future__ import annotations

import threading
from collections.abc import Callable

from .composition import build_connection_reader
from .service import NewsclipService
from .subscription_access import Admission, SubscriptionAccess


class SubscriptionRouting:
    def __init__(
        self,
        actor: str,
        local: NewsclipService,
        access: SubscriptionAccess,
        owner_service: Callable[[str], NewsclipService],
        reader_factory: Callable[..., NewsclipService] = build_connection_reader,
    ) -> None:
        self.actor, self.local, self.access = actor, local, access
        self.owner_service = owner_service
        self.reader_factory = reader_factory
        self._readers: dict[str, NewsclipService] = {}
        self._lock = threading.Lock()
        self._closed = False

    def capture(self, provider: str) -> tuple[NewsclipService, Admission | None]:
        with self._lock:
            if self._closed:
                raise RuntimeError("subscription routing is closed")
        selected = self.local._registry.get(provider)
        if selected.login_recipe is None:
            return self.local, None
        admission = self.access.admit(self.actor, provider)
        if admission.owner == self.actor:
            return self.local, admission
        with self._lock:
            if self._closed:
                raise RuntimeError("subscription routing is closed")
            reader = self._readers.get(admission.owner)
            if reader is None:
                owner = self.owner_service(admission.owner)
                reader = self.reader_factory(
                    requester=self.actor,
                    owner=admission.owner,
                    budget_owner=owner._network,
                )
                # Search refusal is connection health, shared across recipients
                # just like the owner's network budget and native defense root.
                reader._search_refusals = owner._search_refusals
                self._readers[admission.owner] = reader
        return reader, admission

    def reader(self, provider: str) -> NewsclipService:
        return self.capture(provider)[0]

    def close(self) -> None:
        with self._lock:
            self._closed = True
            readers = list(self._readers.values())
            self._readers.clear()
        first_error: Exception | None = None
        for reader in readers:
            try:
                reader.close()
            except Exception as error:
                if first_error is None:
                    first_error = error
        if first_error is not None:
            raise first_error
