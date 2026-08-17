"""Exceptions raised by aiocomelit-viper."""


class ViperError(Exception):
    """Base error for local VIPER communication."""


class ProtocolError(ViperError):
    """A message is malformed or incompatible with the proven protocol."""


class TransportError(ViperError):
    """The TCP transport could not complete an operation."""


class ViperTimeoutError(TransportError):
    """A TCP operation exceeded its configured timeout."""


class ConnectionClosedError(TransportError):
    """The peer closed the TCP stream before a complete frame arrived."""


class HandshakeError(ProtocolError):
    """The CTPP handshake was not confirmed by the peer."""
