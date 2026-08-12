"""
Central logging for the Network Analyzer.

Loguru owns the sinks (rotation, retention, colouring, formatting) while
the standard library's :mod:`logging` remains the API that application
code writes against. An :class:`InterceptHandler` bridges the two.

Why bridge instead of using loguru directly
-------------------------------------------
Two concrete reasons, not stylistic ones:

1. **``%s`` formatting keeps working.** Loguru formats with ``str.format``
   (``{}``), so a call such as ``logger.info("Started %s", name)`` would
   silently emit the literal ``%s``. Existing call sites in
   :mod:`core.scheduler` and :mod:`core.scanner` use ``%s``.
2. **Third-party logs are captured.** scapy, urllib3 and comtypes all log
   through the standard library. Routing that through loguru means their
   warnings land in the same files as ours instead of vanishing.

Sinks
-----
``application.log``
    Everything at the configured level, rotated and retained.
``errors.log``
    ``ERROR`` and above only, for triage.
``events.log``
    Records tagged as domain events -- adapter changes, Wi-Fi events,
    connection changes, speed tests, diagnostics and alerts -- written
    via :meth:`Logger.event`.
"""

from __future__ import annotations

import inspect
import logging
import sys
from typing import Any, Final

from loguru import logger as _loguru

from config import LOG_DIR

#: Marker placed in a record's ``extra`` to route it to ``events.log``.
EVENT_MARKER: Final = "event_type"

DEFAULT_FORMAT: Final = (
    "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
    "<level>{level: <8}</level> | "
    "<cyan>{name}</cyan> | "
    "<level>{message}</level>"
)

FILE_FORMAT: Final = "{time:YYYY-MM-DD HH:mm:ss} | {level: <8} | {name} | {message}"

EVENT_FORMAT: Final = "{time:YYYY-MM-DD HH:mm:ss} | {extra[event_type]: <22} | {message}"

DEFAULTS: Final[dict[str, Any]] = {
    "level": "INFO",
    "console": True,
    "console_level": "INFO",
    "rotation": "10 MB",
    "retention": "30 days",
    "compression": "zip",
    "backtrace": True,
    "diagnose": False,
}


class InterceptHandler(logging.Handler):
    """
    Standard-library handler that forwards every record to loguru.

    Installed on the root logger so that application code and third-party
    libraries share one set of sinks.
    """

    def emit(self, record: logging.LogRecord) -> None:
        """Forward a single standard-library record to loguru."""
        try:
            level: str | int = _loguru.level(record.levelname).name
        except ValueError:
            level = record.levelno

        # Walk out of the logging machinery so the reported source is the
        # caller's module and line, not this handler. Starting at this
        # frame and skipping every frame still inside logging is what
        # makes "{name}" resolve to the caller rather than to "logging".
        frame, depth = inspect.currentframe(), 0

        while frame and (depth == 0 or frame.f_code.co_filename == logging.__file__):
            frame = frame.f_back
            depth += 1

        _loguru.opt(
            depth=depth,
            exception=record.exc_info,
        ).log(level, record.getMessage())


class Logger:
    """
    Configures and hands out loggers for the whole application.

    Initialisation is idempotent and happens automatically on the first
    :meth:`get` call, so callers never have to remember to set it up.
    """

    _initialized: bool = False

    @classmethod
    def initialize(
        cls,
        settings: dict[str, Any] | None = None,
        force: bool = False,
    ) -> None:
        """
        Configure the loguru sinks.

        Args:
            settings: Overrides for :data:`DEFAULTS`, normally the
                contents of ``config/logging.json``.
            force: Reconfigure even if already initialised. Useful when
                the log level changes at runtime.
        """
        if cls._initialized and not force:
            return

        options = {**DEFAULTS, **(settings or {})}

        LOG_DIR.mkdir(parents=True, exist_ok=True)

        _loguru.remove()

        if options["console"]:
            _loguru.add(
                sys.stderr,
                level=options["console_level"],
                format=DEFAULT_FORMAT,
                colorize=True,
                backtrace=options["backtrace"],
                diagnose=options["diagnose"],
                # Domain events are for the operator via the dashboard,
                # not for the console, which would double-report them.
                filter=lambda record: EVENT_MARKER not in record["extra"],
            )

        shared = {
            "rotation": options["rotation"],
            "retention": options["retention"],
            "compression": options["compression"],
            "encoding": "utf-8",
            "enqueue": True,  # safe across the monitor/listener threads
        }

        _loguru.add(
            LOG_DIR / "application.log",
            level=options["level"],
            format=FILE_FORMAT,
            backtrace=options["backtrace"],
            diagnose=options["diagnose"],
            **shared,
        )

        _loguru.add(
            LOG_DIR / "errors.log",
            level="ERROR",
            format=FILE_FORMAT,
            backtrace=True,
            diagnose=options["diagnose"],
            **shared,
        )

        _loguru.add(
            LOG_DIR / "events.log",
            level="DEBUG",
            format=EVENT_FORMAT,
            filter=lambda record: EVENT_MARKER in record["extra"],
            **shared,
        )

        # Route the standard library -- and every third-party library --
        # into the sinks configured above.
        logging.basicConfig(handlers=[InterceptHandler()], level=0, force=True)

        # These libraries log at INFO on every call. pywifi is the worst
        # offender: it prints a five-line block per saved profile, which
        # on a laptop with 20-odd remembered networks buries everything
        # else in the console and the log file.
        for noisy in (
            "scapy",
            "scapy.runtime",
            "urllib3",
            "comtypes",
            "matplotlib",
            "pywifi",
            "pywifi.wifi",
            "pywifi.iface",
            "PIL",
        ):
            logging.getLogger(noisy).setLevel(logging.WARNING)

        cls._initialized = True

    @staticmethod
    def get(name: str) -> logging.Logger:
        """
        Return a standard-library logger wired into the loguru sinks.

        Args:
            name: Logger name, conventionally the caller's ``__name__``.
        """
        Logger.initialize()

        return logging.getLogger(name)

    @staticmethod
    def event(
        event_type: str,
        message: str,
        level: str = "INFO",
        **context: Any,
    ) -> None:
        """
        Record a domain event to ``events.log``.

        Args:
            event_type: Category, e.g. ``"adapter.disconnected"`` or
                ``"wifi.signal.weak"``.
            message: Human-readable description.
            level: Severity name, e.g. ``"INFO"`` or ``"WARNING"``.
            **context: Extra structured fields to attach to the record.
        """
        Logger.initialize()

        _loguru.bind(**{EVENT_MARKER: event_type}, **context).log(level, message)

    @classmethod
    def reset(cls) -> None:
        """
        Remove all sinks and mark the logger uninitialised.

        Used by the test suite so that each test can configure logging
        from a clean slate.
        """
        _loguru.remove()
        cls._initialized = False


#: The underlying loguru logger, for callers that want its richer API
#: (``bind``, ``catch``, ``opt``) rather than the standard-library one.
loguru_logger = _loguru
