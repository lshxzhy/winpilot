# Third-party notices

WinPilot is distributed as source. Install dependencies separately; each
distribution includes its own license terms. No browser or compiler is bundled.

| Direct dependency | License |
| --- | --- |
| pywin32 | Python Software Foundation |
| mcp, anyio, jsonschema | MIT |
| httpx, httpcore, lxml | BSD-3-Clause |
| Pillow | MIT-CMU |
| certifi | MPL-2.0 |
| trafilatura | Apache-2.0 |
| Playwright (browser support) | Apache-2.0 |
| pytest, Ruff (development) | MIT |
| setuptools (build) | MIT |

Windows, the .NET Framework compiler, and browser installations are provided
by the host. For the exact versions and transitive dependencies installed in
an environment, run `python -m pip inspect`.
