"""
Reusable decorators for cross-cutting concerns.

These cover the patterns that recur throughout the managers: retrying a
flaky network call, timing an operation, caching an expensive lookup,
requiring elevation, and converting an unexpected third-party exception
into this application's own hierarchy.
"""

from __future__ import annotations

import functools
import threading
import time
from collections.abc import Callable
from typing import Any, ParamSpec, TypeVar

from core.logger import Logger
from utils.exceptions import NetworkAnalyzerError, PermissionDeniedError

P = ParamSpec("P")
R = TypeVar("R")

logger = Logger.get(__name__)


def retry(
    attempts: int = 3,
    delay: float = 0.5,
    backoff: float = 2.0,
    exceptions: tuple[type[BaseException], ...] = (Exception,),
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """
    Retry a callable when it raises, with exponential backoff.

    Args:
        attempts: Total number of tries, including the first.
        delay: Seconds to wait before the second attempt.
        backoff: Multiplier applied to the delay after each failure.
        exceptions: Exception types that should trigger a retry. Anything
            else propagates immediately.

    Raises:
        ValueError: If ``attempts`` is less than one.
        Exception: The last exception raised, once attempts are exhausted.
    """
    if attempts < 1:
        raise ValueError("attempts must be at least 1")

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            wait = delay
            last: BaseException | None = None

            for attempt in range(1, attempts + 1):
                try:
                    return func(*args, **kwargs)
                except exceptions as exc:
                    last = exc

                    if attempt == attempts:
                        break

                    logger.debug(
                        "%s failed (attempt %s/%s): %s; retrying in %.2fs",
                        func.__qualname__,
                        attempt,
                        attempts,
                        exc,
                        wait,
                    )

                    time.sleep(wait)
                    wait *= backoff

            # Unreachable unless the loop ran zero times, which the
            # attempts >= 1 guard above already rules out.
            assert last is not None
            raise last

        return wrapper

    return decorator


def timed(
    level: int = 10,
    threshold: float = 0.0,
) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """
    Log how long a callable took.

    Args:
        level: Logging level for the message. Defaults to ``DEBUG``.
        threshold: Only log when the call takes at least this many
            seconds, which keeps fast hot-path calls quiet.
    """

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        @functools.wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            started = time.perf_counter()

            try:
                return func(*args, **kwargs)
            finally:
                elapsed = time.perf_counter() - started

                if elapsed >= threshold:
                    logger.log(level, "%s took %.3fs", func.__qualname__, elapsed)

        return wrapper

    return decorator


def cached(ttl: float = 30.0) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """
    Cache a callable's result for ``ttl`` seconds, keyed by its arguments.

    Unlike :func:`functools.lru_cache` the entry expires, which is what
    network data needs: a public IP or adapter list should be reused for
    a few seconds but must not be pinned for the process lifetime.

    The cache is thread-safe, and the wrapper exposes ``cache_clear()``.
    """

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        store: dict[Any, tuple[float, R]] = {}
        lock = threading.Lock()

        @functools.wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            key = (args, tuple(sorted(kwargs.items())))
            now = time.monotonic()

            with lock:
                hit = store.get(key)

                if hit is not None and now - hit[0] < ttl:
                    return hit[1]

            # Computed outside the lock so one slow call cannot block
            # other keys. A duplicate concurrent computation is cheaper
            # than serialising every caller behind one network round trip.
            value = func(*args, **kwargs)

            with lock:
                store[key] = (now, value)

            return value

        def cache_clear() -> None:
            """Discard every cached entry."""
            with lock:
                store.clear()

        wrapper.cache_clear = cache_clear  # type: ignore[attr-defined]

        return wrapper

    return decorator


def requires_admin(func: Callable[P, R]) -> Callable[P, R]:
    """
    Refuse to run unless the process is elevated.

    Raises:
        PermissionDeniedError: If the process lacks Administrator rights.
    """

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        # Imported lazily: utils.permissions imports utils.exceptions,
        # which this module also imports, and a module-level import here
        # would make that cycle load-order dependent.
        from utils.permissions import is_admin

        if not is_admin():
            raise PermissionDeniedError(
                f"{func.__qualname__} requires Administrator privileges. "
                "Re-run the application from an elevated terminal."
            )

        return func(*args, **kwargs)

    return wrapper


def handle_errors(
    default: Any = None,
    exceptions: tuple[type[BaseException], ...] = (Exception,),
    reraise_as: type[NetworkAnalyzerError] | None = None,
) -> Callable[[Callable[P, R]], Callable[P, R | Any]]:
    """
    Log and absorb exceptions from a callable.

    Args:
        default: Value returned when an exception is caught and
            ``reraise_as`` is ``None``.
        exceptions: Exception types to handle.
        reraise_as: If given, re-raise the caught error as this type,
            chaining the original. Use this at boundaries where the
            caller must know the operation failed.

    Note:
        Errors are always logged, never silently discarded.
    """

    def decorator(func: Callable[P, R]) -> Callable[P, R | Any]:
        @functools.wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R | Any:
            try:
                return func(*args, **kwargs)
            except exceptions as exc:
                logger.error("%s failed: %s", func.__qualname__, exc)

                if reraise_as is not None:
                    raise reraise_as(f"{func.__qualname__} failed: {exc}") from exc

                return default

        return wrapper

    return decorator


def synchronized(func: Callable[P, R]) -> Callable[P, R]:
    """
    Serialise calls to a method using its instance's ``_lock``.

    If the instance has no ``_lock``, a reentrant one is created on first
    use so the decorator works on classes that predate it.
    """

    @functools.wraps(func)
    def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
        instance = args[0]

        lock = getattr(instance, "_lock", None)

        if lock is None:
            lock = threading.RLock()
            object.__setattr__(instance, "_lock", lock)

        with lock:
            return func(*args, **kwargs)

    return wrapper


def deprecated(replacement: str) -> Callable[[Callable[P, R]], Callable[P, R]]:
    """Log a warning the first time a deprecated callable is used."""

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        warned = False

        @functools.wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            nonlocal warned

            if not warned:
                warned = True
                logger.warning(
                    "%s is deprecated; use %s instead",
                    func.__qualname__,
                    replacement,
                )

            return func(*args, **kwargs)

        return wrapper

    return decorator
