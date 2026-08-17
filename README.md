# aiocomelit-viper

`aiocomelit-viper` is an early, async Python implementation of the local
Comelit VIPER protocol. It communicates directly with a compatible device on
TCP port 64100; it has no cloud dependency.

The current scope is the proven TCP framing and CTPP command primitives ported
from the reverse-engineered Rust project
[grdw/viper-client](https://github.com/grdw/viper-client). The public API is
intentionally small while the protocol is validated. UDP/RTP media, G.711, and
video support will be added only after packet and negotiation details are
established from captures or APK analysis.

```python
from aiocomelit_viper import ViperClient

async with await ViperClient.connect("192.0.2.10") as client:
    response = await client.request("INFO", {"message": "server-info"})
```

This is pre-alpha reverse-engineering software. Do not rely on it for security
or access control without validating it against your installation.

## Development

Install with `pip install -e .[dev]`, then run `pytest`, `ruff check .`, and
`mypy src`.
