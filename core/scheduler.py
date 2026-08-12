from __future__ import annotations

import threading
import time
from collections.abc import Callable

from core.logger import Logger

logger = Logger.get(__name__)


class RepeatingTask:
    """
    Executes a callable repeatedly at a fixed interval.
    """

    def __init__(
        self,
        interval: float,
        target: Callable,
        *args,
        **kwargs,
    ) -> None:
        self.interval = interval
        self.target = target
        self.args = args
        self.kwargs = kwargs

        self._running = False
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._running:
            return

        self._running = True

        self._thread = threading.Thread(
            target=self._loop,
            daemon=True,
        )

        self._thread.start()

        logger.info("Started task %s", self.target.__name__)

    def stop(self) -> None:
        self._running = False

        if self._thread:
            self._thread.join(timeout=1)

        logger.info("Stopped task %s", self.target.__name__)

    def _loop(self) -> None:
        while self._running:
            try:
                self.target(*self.args, **self.kwargs)
            except Exception as exc:
                logger.exception(exc)

            time.sleep(self.interval)
