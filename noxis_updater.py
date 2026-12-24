"""Check public NOXIS releases without installing software in the background."""

import json
import re
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

REPOSITORY = "BYlbyshik/NOXIS"
RELEASES_URL = f"https://github.com/{REPOSITORY}/releases"
LATEST_RELEASE_API = f"https://api.github.com/repos/{REPOSITORY}/releases/latest"


class UpdateCheckError(RuntimeError):
    """The latest release could not be determined."""


def _version_key(version: str) -> tuple[int, int, int]:
    match = re.fullmatch(r"v?([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6})", version)
    if not match:
        raise ValueError(f"Unknown release version: {version}")
    major, minor, patch = (int(value) for value in match.groups())
    return major, minor, patch


def check_update(current: str) -> dict:
    request = Request(
        LATEST_RELEASE_API,
        headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": f"NOXIS/{current}",
        },
    )
    try:
        with urlopen(request, timeout=8) as response:
            metadata = json.loads(response.read(2_000_000))
    except HTTPError as error:
        if error.code == 404:
            return {"ok": True, "current": current, "latest": "", "available": False, "url": RELEASES_URL}
        raise UpdateCheckError(f"GitHub вернул ошибку HTTP {error.code}.") from error
    except (URLError, OSError, ValueError) as error:
        raise UpdateCheckError("Не удалось получить сведения об обновлении с GitHub.") from error

    try:
        tag = metadata["tag_name"]
        available = _version_key(tag) > _version_key(current)
    except (TypeError, KeyError, ValueError) as error:
        raise UpdateCheckError("GitHub вернул выпуск с неизвестным номером версии.") from error
    return {
        "ok": True,
        "current": current,
        "latest": tag.removeprefix("v"),
        "available": available,
        "url": f"{RELEASES_URL}/tag/{tag}" if available else RELEASES_URL,
    }
