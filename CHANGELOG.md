# Changelog

## v0.2.1

- MCP now advertises window focus policies and ordinary-window sequence keys. The service still validates each target.
- Native builds track SHA-256 hashes for three helpers and eight C# inputs. Rebuild with `scripts/build_native.ps1` after updating.
- WinForms text boxes backed by the Edit class use the fast text path.
- Isolated offline fixtures keep tests independent of installed helpers. Frame diagnostics omit UIA text, and sensitive form fields are excluded from record reads and automatic submission via Enter.
