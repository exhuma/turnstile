"""
Spans for OpenTelemetry. They cost next to nothing if nobody collects them.
"""

from collections.abc import Iterator, Mapping
from contextlib import contextmanager

from opentelemetry import trace


@contextmanager
def span(
    name: str,
    attributes: Mapping[str, str | int] | None = None,
    *,
    client: bool = False,
) -> Iterator[trace.Span]:
    """
    Run the enclosed code in a span. An exception marks it as failed.

    Set *client* for a request to another server.
    """
    with trace.get_tracer("turnstile").start_as_current_span(
        name,
        kind=trace.SpanKind.CLIENT if client else trace.SpanKind.INTERNAL,
        attributes=attributes,
        record_exception=False,
        set_status_on_exception=False,
    ) as current:
        try:
            yield current
        except Exception as error:
            # Not the message: it may contain values from the database.
            current.set_status(trace.StatusCode.ERROR)
            current.set_attribute("error.type", type(error).__name__)
            raise
