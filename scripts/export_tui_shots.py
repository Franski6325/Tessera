"""Export SVG screenshots of the TUI for documentation or walkthrough artifacts."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

from tessera.tui.app import TesseraApp


async def _shots(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    app = TesseraApp(lang="it")
    async with app.run_test(size=(128, 40)) as pilot:
        await pilot.pause()
        (dest / "tui_welcome.svg").write_text(
            app.export_screenshot(title="tessera welcome"), encoding="utf-8"
        )
        for step in ("hardware", "power", "roles", "security", "packages", "managers", "review"):
            await app.goto(step)
            await pilot.pause()
            (dest / f"tui_{step}.svg").write_text(
                app.export_screenshot(title=f"tessera {step}"), encoding="utf-8"
            )


def main() -> None:
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("artifacts/shots")
    asyncio.run(_shots(dest))
    print(f"shots → {dest}")


if __name__ == "__main__":
    main()
