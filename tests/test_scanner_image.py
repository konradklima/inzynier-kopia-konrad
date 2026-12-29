import subprocess
from datetime import UTC, datetime, timedelta

import pytest

from bezpieczna_strona import docker_env


class FakeDocker:
    """Images by name, and what the registry has under the name of ZAP."""

    def __init__(self, *, built: str | None, newest: str | None, zap: str = "old-zap") -> None:
        self.images = {docker_env.ZAP_IMAGE: zap}
        self.built = built
        self.newest = newest
        self.commands: list[str] = []
        self.removed: list[str] = []

    def answers(self, *args: str) -> str | None:
        return self.built if args[-1] == docker_env.SCANNER_IMAGE else self.images.get(args[-1])

    def run(self, *args: str, timeout: float = 15) -> subprocess.CompletedProcess[str]:
        if args[:2] == ("image", "rm"):
            self.removed.append(args[2])
        return subprocess.CompletedProcess(args, 0, "", "")

    def run_long(self, *args: str, **_: object) -> int:
        self.commands.append(args[0])
        if self.newest is None:
            return 1
        if args[0] == "pull":
            self.images[docker_env.ZAP_IMAGE] = self.newest
        return 0


def built(days_ago: int, recipe: str = docker_env._IMAGE_RECIPE) -> str:
    return f"{(datetime.now(UTC) - timedelta(days=days_ago)).isoformat()} {recipe}"


def test_fresh_image_is_used_without_asking_the_internet():
    docker = FakeDocker(built=built(3), newest="new-zap")
    assert docker_env.scanner_image(docker) == docker_env.SCANNER_IMAGE
    assert docker.commands == []


@pytest.mark.parametrize("existing", [None, built(20), built(1, recipe=""), built(1, recipe="1")])
def test_old_image_is_replaced_with_the_newest_zap(existing):
    docker = FakeDocker(built=existing, newest="new-zap")
    assert docker_env.scanner_image(docker) == docker_env.SCANNER_IMAGE
    assert docker.commands == ["pull", "build"]
    assert docker.removed == ["old-zap"]


def test_zap_that_is_already_the_newest_stays():
    docker = FakeDocker(built=built(20), newest="old-zap")
    docker_env.scanner_image(docker)
    assert docker.removed == []


@pytest.mark.parametrize("existing, image", [(built(20), docker_env.SCANNER_IMAGE), (None, None)])
def test_without_the_internet_the_scan_uses_what_is_on_the_computer(existing, image):
    docker = FakeDocker(built=existing, newest=None)
    assert docker_env.scanner_image(docker) == image
    assert docker.removed == []
