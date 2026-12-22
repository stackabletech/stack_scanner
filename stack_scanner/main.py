import concurrent.futures
import contextlib
import datetime
import functools
import gzip
import io
import itertools
import os
import re
import shutil
import subprocess
import sys
import json
import base64
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request

from typing import Callable, Iterator, NamedTuple, Optional


# Product images that are not scanned, either because they never run as part of a
# Stackable Data Platform deployment (build and test images), or because their
# contents are a strict subset of a product image that is already scanned.
#
# The base and subset images are not skipped to save time only: scanning them would
# report the same components a second time, under a product name that no
# deployment actually runs.
excluded_products = [
    # Build-only base images, never pushed to the registry.
    "java-base",
    "stackable-base",
    # Only used to build and test the platform, never deployed with it.
    "java-devel",
    "testing-tools",
    "kafka-testing-tools",
    # java-base is built on top of vector, and the products that do not use
    # java-base are built on top of vector directly, so every component of the
    # vector image is already reported by the product images.
    "vector",
    # Built on top of java-base, and its only other content is the Trino CLI,
    # which its SBOM does not cover: the CLI is downloaded as an extensionless
    # file, so no SBOM generator recognises it as a jar. Scanning the image would
    # therefore report the java-base and vector components a second time without
    # covering the CLI itself.
    "trino-cli",
]


def _is_excluded(product_name: str) -> bool:
    """Check whether a product image is excluded, see excluded_products.

    Newer docker-images revisions nest some images below a directory, such as
    "testing-tools/hive", so an excluded name also excludes everything below it.
    """
    return any(
        product_name == excluded or product_name.startswith(f"{excluded}/")
        for excluded in excluded_products
    )


REGISTRY_URL = "oci.stackable.tech"
HARBOR_API_BASE = f"https://{REGISTRY_URL}/api/v2.0"
SDP_PROJECT = "sdp"
MAX_AGE_DAYS = 180
SECOBSERVE_API_BASE_URL = "https://secobserve-backend.apps.stackable.tech"
SECOBSERVE_SCANNER_IMAGE = "oci.stackable.tech/stackable/secobserve-scanners:latest"
DEV_RELEASE = "0.0.0-dev"

# Seconds to wait for an HTTP response. Without a timeout a stalled connection
# would block the run until the CI job is cancelled.
_HTTP_TIMEOUT = 60

_PR_TAG_RE = re.compile(r"-pr\d+")

# Cosign stores signatures, attestations and SBOMs as separate artifacts tagged
# "sha256-<digest>.sig"/".att"/".sbom". They are not container images and must not
# be scanned.
_COSIGN_TAG_RE = re.compile(r"^sha256-[0-9a-f]{64}\.(sig|att|sbom)$")

# Stable release tags follow calendar versioning, e.g. "26.3.0". Pre-release tags
# such as "26.3.0-rc1" or "24.11.0-test1" carry a suffix and are excluded.
_STABLE_RELEASE_RE = re.compile(r"^\d+\.\d+\.\d+$")

# Additional images to scan that are not part of the regular versioned release.
# These are third-party or infrastructure images referenced by the Stackable platform.
#
# The CSI sidecars are mirrored into our registry only occasionally (see the
# mirror.yaml workflow in docker-images), so their Harbor push_time says when the
# mirror ran, not which tag the platform actually deploys. For those images the
# deployed tag is read from the Helm values of the operators that run them (see
# "helm_values_image" and _CSI_SIDECAR_SOURCES) and scanned in addition to
# whatever recent tags Harbor reports, so both the shipped version and a freshly
# mirrored candidate are covered.
ADDITIONAL_IMAGES = [
    {
        "project": "sdp",
        "repository": "sig-storage/csi-node-driver-registrar",
        "product_name": "csi-node-driver-registrar",
        "helm_values_image": "csi-node-driver-registrar",
    },
    {
        "project": "sdp",
        "repository": "sig-storage/csi-provisioner",
        "product_name": "csi-provisioner",
        "helm_values_image": "csi-provisioner",
    },
    {"project": "sdp", "repository": "cockpit", "product_name": "cockpit"},
]


# The CSI sidecars are deployed by the secret- and listener-operator, which pin the
# tag they run in their Helm values. Mapping each image to the operators and the
# values path holding its tag lets the deployed tags be read from the source of
# truth instead of being hardcoded here.
_CSI_SIDECAR_SOURCES = {
    "csi-provisioner": [
        ("secret-operator", ("csiNodeDriver", "externalProvisioner")),
        ("listener-operator", ("csiProvisioner", "externalProvisioner")),
    ],
    "csi-node-driver-registrar": [
        ("secret-operator", ("csiNodeDriver", "nodeDriverRegistrar")),
        ("listener-operator", ("csiNodeDriver", "nodeDriverRegistrar")),
    ],
}

_HELM_VALUES_URL = (
    "https://raw.githubusercontent.com/stackabletech/{operator}/{ref}"
    "/deploy/helm/{operator}/values.yaml"
)

_helm_values_cache: dict[tuple[str, str], dict | None] = {}


def _get_operator_helm_values(operator: str, release: str) -> dict | None:
    """Fetch and parse the Helm values of an operator for a given release.

    The dev release is read from ``main``, every other release from its git tag, so
    the tags reported for a release are the ones that release actually deploys.
    Returns None when the file cannot be fetched or parsed.
    """
    cache_key = (operator, release)
    if cache_key in _helm_values_cache:
        return _helm_values_cache[cache_key]

    ref = "refs/heads/main" if release == DEV_RELEASE else f"refs/tags/{release}"
    url = _HELM_VALUES_URL.format(operator=operator, ref=ref)

    values: dict | None = None
    try:
        import yaml

        request = urllib.request.Request(url)
        request.add_header("User-Agent", "stack-scanner")
        with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT) as response:
            values = yaml.safe_load(response.read())
    except ImportError:
        print("WARNING: PyYAML is not available, cannot read operator Helm values.")
    except (urllib.error.URLError, TimeoutError, ValueError) as error:
        print(f"WARNING: Could not fetch Helm values from {url}: {error}")

    _helm_values_cache[cache_key] = values
    return values


def get_deployed_sidecar_tags(image_name: str, release: str) -> list[str]:
    """Return the tags a given release deploys for a sidecar image.

    The tags of all operators running the image are collected, because nothing
    guarantees that they pin the same version. An empty list is returned when no
    tag could be determined, in which case the caller falls back to whatever tags
    Harbor reports.
    """
    tags: list[str] = []

    for operator, values_path in _CSI_SIDECAR_SOURCES.get(image_name, []):
        values = _get_operator_helm_values(operator, release)
        if values is None:
            continue

        node: object = values
        for key in (*values_path, "image", "tag"):
            if not isinstance(node, dict) or key not in node:
                print(
                    f"WARNING: {'.'.join(values_path)}.image.tag not found in the "
                    f"{operator} Helm values of {release}."
                )
                node = None
                break
            node = node[key]

        if isinstance(node, str):
            print(f"{operator} ({release}) deploys {image_name}:{node}")
            if node not in tags:
                tags.append(node)

    return tags


class _NotFound:
    """Returned by harbor_api_request when Harbor answers 404 Not Found."""


NOT_FOUND = _NotFound()


def harbor_api_request(
    path: str, params: dict | None = None
) -> list | dict | _NotFound | None:
    """Make a request to the Harbor API and return parsed JSON.

    Returns NOT_FOUND if the requested resource does not exist, and None on any
    other failure. Requests that time out or fail to connect are retried, because
    Harbor occasionally stalls for longer than the timeout.
    """
    url = f"{HARBOR_API_BASE}{path}"
    if params:
        url += "?" + urllib.parse.urlencode(params)

    request = urllib.request.Request(url)

    username = os.environ.get("HARBOR_USERNAME")
    password = os.environ.get("HARBOR_PASSWORD")
    if username and password:
        credentials = base64.b64encode(f"{username}:{password}".encode()).decode()
        request.add_header("Authorization", f"Basic {credentials}")

    attempts = 3
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            if error.code == 404:
                return NOT_FOUND
            print(f"Harbor API request failed for {path}: {error}")
            return None
        except (urllib.error.URLError, TimeoutError) as error:
            print(
                f"Harbor API request failed for {path} "
                f"(attempt {attempt} of {attempts}): {error}"
            )
            if attempt < attempts:
                time.sleep(5)
        except json.JSONDecodeError as error:
            print(f"Harbor API request failed for {path}: {error}")
            return None
    return None


def _iter_harbor_tagged_artifacts(
    project: str, repository: str
) -> list[tuple[datetime.datetime | None, list[str]]] | None:
    """Paginate all tagged artifacts for a Harbor repository.

    Returns a list of (push_time, tag_names) pairs, where push_time is None when
    the timestamp is missing or unparseable. PR-tagged artifacts are excluded.
    Returns None when the Harbor API is unreachable.
    """
    encoded_repo = urllib.parse.quote(repository, safe="")
    path = f"/projects/{project}/repositories/{encoded_repo}/artifacts"

    result: list[tuple[datetime.datetime | None, list[str]]] = []
    page = 1
    page_size = 100

    while True:
        artifacts = harbor_api_request(
            path, {"page": page, "page_size": page_size, "with_tag": "true"}
        )
        if artifacts is None or artifacts is NOT_FOUND:
            return None

        if not artifacts:
            break

        for artifact in artifacts:
            artifact_tags = [
                tag["name"]
                for tag in (artifact.get("tags") or [])
                if not _PR_TAG_RE.search(tag["name"])
                and not _COSIGN_TAG_RE.match(tag["name"])
            ]
            if not artifact_tags:
                continue

            push_time: datetime.datetime | None = None
            push_time_str = artifact.get("push_time")
            if push_time_str:
                try:
                    push_time = datetime.datetime.fromisoformat(
                        push_time_str.replace("Z", "+00:00")
                    )
                except ValueError:
                    pass

            result.append((push_time, artifact_tags))

        if len(artifacts) < page_size:
            break
        page += 1

    return result


def get_harbor_tags(
    project: str, repository: str
) -> tuple[list[str], str | None] | None:
    """Return (recent_tags, latest_tag) for a Harbor repository in a single API pass.

    recent_tags contains tags pushed within the last MAX_AGE_DAYS days; artifacts
    without a parseable push_time are included conservatively. latest_tag is the
    tag from the most recently pushed artifact with a parseable timestamp, or None.
    Returns None when the Harbor API is unreachable.
    """
    artifact_data = _iter_harbor_tagged_artifacts(project, repository)
    if artifact_data is None:
        return None

    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(
        days=MAX_AGE_DAYS
    )
    recent_tags: list[str] = []
    latest_tag: str | None = None
    latest_time: datetime.datetime | None = None

    for push_time, artifact_tags in artifact_data:
        if push_time is None or push_time >= cutoff:
            recent_tags.extend(artifact_tags)
        if push_time is not None and (latest_time is None or push_time > latest_time):
            latest_time = push_time
            latest_tag = artifact_tags[0]

    return recent_tags, latest_tag


def get_project_repositories(project: str) -> set[str] | None:
    """Return all repository names of a Harbor project, without the project prefix.

    Names are relative to the project, so ``sdp/testing-tools/hive`` is returned
    as ``testing-tools/hive``. Returns None when the Harbor API is unreachable.
    """
    repositories: set[str] = set()
    prefix = f"{project}/"
    page = 1
    page_size = 100

    while True:
        result = harbor_api_request(
            f"/projects/{project}/repositories",
            {"page": page, "page_size": page_size},
        )
        if result is None or result is NOT_FOUND:
            return None

        if not result:
            break

        for repository in result:
            repositories.add(repository["name"].removeprefix(prefix))

        if len(result) < page_size:
            break
        page += 1

    return repositories


_project_repositories: dict[str, set[str] | None] = {}


def repository_exists(project: str, repository: str) -> bool:
    """Check whether a repository is published in a Harbor project.

    ``cargo boil image list`` recurses into build-only local images such as
    ``hadoop/hadoop`` or ``hbase/hbase-opa-authorizer``, which are never pushed to
    the registry. Attempting to scan them wastes a cosign verification, a
    container start and two rejected uploads each, which added up to roughly an
    eighth of the total scan time.

    The repository list is fetched once per project and cached. If Harbor is
    unreachable everything is let through, so an API outage degrades to scanning
    too much rather than silently scanning nothing.
    """
    if project not in _project_repositories:
        repositories = get_project_repositories(project)
        _project_repositories[project] = repositories
        if repositories is None:
            print(
                f"WARNING: Could not list the repositories of Harbor project {project}, "
                "scanning all of its images without filtering."
            )
        else:
            print(f"Found {len(repositories)} repositories in Harbor project {project}")

    repositories = _project_repositories[project]
    if repositories is None:
        return True

    return repository in repositories


# Almost every image is published to the SDP project, so only the exceptions
# configure something else. The result is cached per image name and the cache is
# cleared whenever docker-images is checked out at another release, because an
# image can be published to another project in another release.
_image_projects: dict[str, str] = {}

_REGISTRY_NAMESPACE_RE = re.compile(
    r"^\s*registry-namespace:\s*(\S+)\s*$", re.MULTILINE
)


def _project_from_boil_config(image_name: str, docker_images_dir: str) -> str | None:
    """Return the registry namespace from the boil config of an image, if configured."""
    config_path = os.path.join(docker_images_dir, image_name, "boil-config.toml")
    if not os.path.exists(config_path):
        return None

    try:
        import tomllib

        with open(config_path, "rb") as config_file:
            config = tomllib.load(config_file)
    except (ImportError, ValueError, OSError) as error:
        print(f"WARNING: Could not read {config_path}: {error}")
        return None

    registry = config.get("metadata", {}).get("registries", {}).get(REGISTRY_URL, {})
    return registry.get("namespace")


def _project_from_build_workflow(image_name: str, docker_images_dir: str) -> str | None:
    """Return the registry namespace the build workflow of an image pushes to.

    Some workflow file names spell the image name with underscores, so both
    spellings are tried.
    """
    workflow_dir = os.path.join(docker_images_dir, ".github", "workflows")
    for name in {image_name, image_name.replace("-", "_")}:
        workflow_path = os.path.join(workflow_dir, f"build_{name}.yaml")
        if not os.path.exists(workflow_path):
            continue

        try:
            with open(workflow_path) as workflow_file:
                match = _REGISTRY_NAMESPACE_RE.search(workflow_file.read())
        except OSError as error:
            print(f"WARNING: Could not read {workflow_path}: {error}")
            continue

        if match:
            return match.group(1)

    return None


def get_image_project(image_name: str, docker_images_dir: str = "docker-images") -> str:
    """Return the Harbor project an image is published to.

    The project is the registry namespace the image is pushed to, which is
    "stackable" for spark-connect-client and "sdp" for every other image at the
    time of writing. It is read from the boil config of the image, falling back to
    the build workflow because "metadata.registries" was only introduced after the
    releases that are still being scanned, and finally to the SDP project.
    """
    if image_name in _image_projects:
        return _image_projects[image_name]

    project = (
        _project_from_boil_config(image_name, docker_images_dir)
        or _project_from_build_workflow(image_name, docker_images_dir)
        or SDP_PROJECT
    )

    if project != SDP_PROJECT:
        print(f"{image_name} is published to the Harbor project {project}")

    _image_projects[image_name] = project
    return project


def get_latest_releases(
    count: int, docker_images_dir: str = "docker-images"
) -> list[str]:
    """Return the releases to scan of the most recent SDP release lines.

    Releases are calendar-versioned git tags (e.g. "26.3.0") in the docker-images
    repo. A release line is identified by year and month ("26.3"). Of each of the
    last `count` lines, the first release ("26.3.0") and the newest patch release
    ("26.3.1") are returned, because both are deployed: not everyone upgrades to
    the patch release. The lines are counted, not the releases, so a patch
    release does not push the previous release line out of the selection.
    Pre-release tags such as "26.3.0-rc1" are ignored. Tags are fetched first so
    the result is not limited to whatever was already checked out locally.
    """
    subprocess.run(["git", "fetch", "--tags", "--force"], cwd=docker_images_dir)

    result = subprocess.run(
        ["git", "tag"],
        cwd=docker_images_dir,
        capture_output=True,
        text=True,
        check=True,
    )

    return _releases_per_release_line(result.stdout.split(), count)


def _releases_per_release_line(tags: list[str], count: int) -> list[str]:
    """Return the first and the newest release of each of the last `count` release lines.

    E.g. ["26.3.0", "26.7.0", "26.7.1", "26.7.2", "26.11.0"] with a count of 2
    yields ["26.7.0", "26.7.2", "26.11.0"]. A line without a ".0" release only
    returns its newest one.
    """
    patches: dict[tuple[int, int], set[int]] = {}
    for tag in tags:
        if not _STABLE_RELEASE_RE.match(tag):
            continue
        year, month, patch = (int(part) for part in tag.split("."))
        patches.setdefault((year, month), set()).add(patch)

    releases = []
    for year, month in sorted(patches)[-count:]:
        line_patches = patches[(year, month)]
        for patch in sorted({0, max(line_patches)} & line_patches):
            releases.append(f"{year}.{month}.{patch}")
    return releases


def get_latest_github_release(owner: str, repo: str) -> str | None:
    """Fetch the tag name of the latest GitHub release for a repository."""
    url = f"https://api.github.com/repos/{owner}/{repo}/releases/latest"
    request = urllib.request.Request(url)
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("User-Agent", "stack-scanner")

    try:
        with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT) as response:
            data = json.load(response)
            return data["tag_name"]
    except (
        urllib.error.URLError,
        TimeoutError,
        json.JSONDecodeError,
        KeyError,
    ) as error:
        print(f"Failed to fetch latest {owner}/{repo} release: {error}")
        return None


# CycloneDX SBOMs that are published as GitHub release assets instead of being
# attached to a container image.
#
# Asset file names may contain the placeholders {tag} (the release tag as
# published, e.g. "v0.1.1") and {version} (the tag without a leading "v").
#
# "branch_suffix" is appended to the version to form the SecObserve branch name.
# It is required whenever a project publishes SBOMs for several build targets
# whose component sets differ: importing a report resolves every observation of
# the branch that the report does not contain, so targets sharing a branch would
# keep resolving each other's findings.
GITHUB_SBOM_RELEASES = [
    {
        "repository": "stackable-cockpit",
        "product_name": "stackablectl",
        # Both binaries are built from the same lockfile and their SBOMs list
        # identical components, so they can share a branch.
        "assets": [
            {"file": "stackablectl-x86_64-unknown-linux-gnu.cdx.xml"},
            {"file": "stackablectl-aarch64-unknown-linux-gnu.cdx.xml"},
        ],
    },
    {
        "repository": "stackable-odbc-trino",
        "product_name": "stackable-odbc-trino",
        # The release also ships an SBOM for the Power BI connector
        # (StackableTrinoODBC-<version>.cdx.json), which describes the .mez
        # archive itself and lists no components, so there is nothing to scan.
        "assets": [
            {
                "file": "stackable-odbc-trino-{version}-linux-x64.cdx.json",
                "branch_suffix": "-linux-x64",
            },
            {
                "file": "stackable-odbc-trino-{version}-windows-x64.cdx.json",
                "branch_suffix": "-windows-x64",
            },
        ],
    },
    {
        "repository": "stackable-odbc-sqlite",
        "product_name": "stackable-odbc-sqlite",
        "assets": [
            {
                "file": "stackable-odbc-sqlite-{version}-linux-x64.cdx.json",
                "branch_suffix": "-linux-x64",
            },
            {
                "file": "stackable-odbc-sqlite-{version}-windows-x64.cdx.json",
                "branch_suffix": "-windows-x64",
            },
        ],
    },
]

_GITHUB_SBOM_OWNER = "stackabletech"

# Downloads are kept out of /tmp/stackable itself so that an asset that is
# already CycloneDX JSON does not collide with its converted counterpart.
_SBOM_DOWNLOAD_DIR = "/tmp/stackable/downloads"


def _download_file(url: str, path: str) -> bool:
    """Download a URL to a local path and report whether it succeeded."""
    request = urllib.request.Request(url)
    request.add_header("User-Agent", "stack-scanner")

    try:
        with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT) as response:
            with open(path, "wb") as f:
                f.write(response.read())
    except (urllib.error.URLError, TimeoutError) as error:
        print(f"Failed to download {url}: {error}")
        return False

    print(f"Downloaded {url} to {path}")
    return True


def _convert_to_cyclonedx_json(input_path: str, output_path: str) -> bool:
    """Convert an SBOM to CycloneDX JSON 1.5 and report whether it succeeded.

    Both scanners need this normalisation: Trivy does not read CycloneDX XML at
    all, and Grype rejects documents that declare a spec version it does not know
    yet, failing with "sbom format not recognized" on the 1.7 documents the ODBC
    drivers publish. 1.5 is understood by every scanner version in use.
    """
    input_format = "xml" if input_path.endswith(".xml") else "json"

    result = subprocess.run(
        [
            "cyclonedx",
            "convert",
            "--input-file",
            input_path,
            "--input-format",
            input_format,
            "--output-file",
            output_path,
            "--output-format",
            "json",
            "--output-version",
            "v1_5",
        ],
    )
    if result.returncode != 0:
        print(f"Failed to convert {input_path} to CycloneDX JSON 1.5")
        return False

    print(f"Converted {input_path} to {output_path}")
    return True


def collect_github_release_sbom_jobs(
    secobserve_api_token: str, upload_sbom: Optional[bool] = False
) -> list["ScanJob"]:
    """Download the SBOMs of the latest release of each GitHub project.

    The projects in GITHUB_SBOM_RELEASES publish CycloneDX SBOMs as release
    assets next to their binaries. Each asset is downloaded and normalised to
    CycloneDX JSON 1.5, and a job scanning it with Trivy and Grype in SBOM mode is
    returned for it.
    """
    os.makedirs(_SBOM_DOWNLOAD_DIR, exist_ok=True)
    jobs: list[ScanJob] = []

    for project in GITHUB_SBOM_RELEASES:
        repository = project["repository"]
        product_name = project["product_name"]

        tag = get_latest_github_release(_GITHUB_SBOM_OWNER, repository)
        if tag is None:
            print(
                f"WARNING: Could not determine latest {repository} release, skipping."
            )
            continue

        # The ODBC drivers tag their releases "v<version>" but name the assets
        # after the bare version, which also makes for a nicer branch name.
        version = tag.removeprefix("v")

        print(f"Collecting the SBOMs of {product_name} {tag}")

        for asset in project["assets"]:
            file_name = asset["file"].format(tag=tag, version=version)
            download_url = (
                f"https://github.com/{_GITHUB_SBOM_OWNER}/{repository}"
                f"/releases/download/{tag}/{file_name}"
            )
            download_path = f"{_SBOM_DOWNLOAD_DIR}/{file_name}"

            if not _download_file(download_url, download_path):
                continue

            json_name = re.sub(r"\.cdx\.(xml|json)$", ".cdx.json", file_name)
            if not _convert_to_cyclonedx_json(
                download_path, f"/tmp/stackable/{json_name}"
            ):
                continue

            jobs.append(
                ScanJob(
                    f"{product_name} {json_name}",
                    functools.partial(
                        scan_sbom,
                        secobserve_api_token,
                        json_name,
                        product_name,
                        f"{version}{asset.get('branch_suffix', '')}",
                        upload_sbom=upload_sbom,
                    ),
                    product_name,
                )
            )

    return jobs


class ScanJob(NamedTuple):
    """One target to scan and upload, see run_jobs."""

    label: str
    # Returns whether the target was scanned and its results uploaded.
    run: Callable[[], bool]
    # The SecObserve product the results are uploaded to, see _interleave_products.
    product: str


class _JobOutput(io.TextIOBase):
    """Replacement for sys.stdout that keeps the output of parallel jobs apart.

    The output of a job is collected while it runs and written in one piece when
    it ends, so the logs of jobs running at the same time don't interleave. The
    output of every other thread is written immediately.
    """

    def __init__(self, stream: io.TextIOBase) -> None:
        super().__init__()
        self._stream = stream
        self._local = threading.local()
        self._lock = threading.Lock()

    def writable(self) -> bool:
        return True

    def write(self, text: str) -> int:
        buffer = getattr(self._local, "buffer", None)
        if buffer is not None:
            buffer.append(text)
        else:
            with self._lock:
                self._stream.write(text)
                self._stream.flush()
        return len(text)

    def flush(self) -> None:
        with self._lock:
            self._stream.flush()

    @contextlib.contextmanager
    def capture(self) -> Iterator[None]:
        """Collect the output of the current thread and write it when done."""
        self._local.buffer = []
        try:
            yield
        finally:
            text = "".join(self._local.buffer)
            self._local.buffer = None
            self.write(text)


# The scanner containers mount /tmp/stackable at /tmp. The scanner databases are
# kept there so they are downloaded once per run, see update_scanner_databases.
_SCANNER_CACHE_ENV = {
    "TMPDIR": "/tmp/trivy_tmp",
    "TRIVY_CACHE_DIR": "/tmp/trivy_cache",
    "GRYPE_DB_CACHE_DIR": "/tmp/grype_db_cache",
}

# Every job gets a directory of its own for the files it hands to the scanner
# container, so jobs running in parallel don't overwrite each other's files.
_JOBS_DIR = "/tmp/stackable/jobs"
_JOBS_CONTAINER_DIR = "/tmp/jobs"


def _build_base_env(
    secobserve_api_token: str, product_name: str, branch_name: str
) -> dict:
    return {
        "SO_PRODUCT_NAME": product_name,
        "SO_API_BASE_URL": SECOBSERVE_API_BASE_URL,
        "SO_API_TOKEN": secobserve_api_token,
        "SO_BRANCH_NAME": branch_name,
        "SO_SUPPRESS_LICENSES": "true",
        **_SCANNER_CACHE_ENV,
        # The databases are downloaded before the scans start. Scans running in
        # parallel must not update them while other scans read them.
        "TRIVY_SKIP_DB_UPDATE": "true",
        "TRIVY_SKIP_JAVA_DB_UPDATE": "true",
        "GRYPE_DB_AUTO_UPDATE": "false",
        # Trivy's default file system cache is a database that only one Trivy
        # process can open at a time, which serialises parallel scans. Nothing in
        # it is reused across scans, so it is kept in memory instead.
        "TRIVY_CACHE_BACKEND": "memory",
    }


def update_scanner_databases() -> bool:
    """Pull the scanner image and download the Trivy and Grype databases.

    This runs once before the scans start, so the scans can skip updating the
    databases, see _build_base_env. Returns whether the databases are available.
    """
    pull = subprocess.run(["docker", "pull", "--quiet", SECOBSERVE_SCANNER_IMAGE])
    if pull.returncode != 0:
        print(
            f"WARNING: Could not pull {SECOBSERVE_SCANNER_IMAGE}, using the local one"
        )

    cmd = [
        "docker",
        "run",
        "--rm",
        "--entrypoint",
        "/bin/sh",
        "-v",
        "/tmp/stackable:/tmp",
    ]
    for key, value in _SCANNER_CACHE_ENV.items():
        cmd.extend(["-e", f"{key}={value}"])
    cmd.extend(
        [
            SECOBSERVE_SCANNER_IMAGE,
            "-c",
            "trivy image --download-db-only --no-progress && grype db update",
        ]
    )

    print("Downloading the Trivy and Grype databases")
    return subprocess.run(cmd).returncode == 0


@contextlib.contextmanager
def _job_directory() -> Iterator[tuple[str, str]]:
    """Create a directory for the files of one job and remove it afterwards.

    Yields its path on the host and the path the scanner container sees it at.
    """
    os.makedirs(_JOBS_DIR, exist_ok=True)
    path = tempfile.mkdtemp(dir=_JOBS_DIR)
    # mkdtemp restricts access to the current user, but the scanner container may
    # run as another one.
    os.chmod(path, 0o755)
    try:
        yield path, f"{_JOBS_CONTAINER_DIR}/{os.path.basename(path)}"
    finally:
        shutil.rmtree(path, ignore_errors=True)


# Report file names written inside the scanner container. Trivy and Grype scan
# the same target independently into separate files, so they never collide.
_TRIVY_REPORT = "trivy.json"
_GRYPE_REPORT = "grype.json"


def _combined_scan_script(
    env: dict,
    mode: str,
    upload_sbom: Optional[bool] = False,
    advisory_report: str | None = None,
    trivy_library_only: bool = False,
) -> str:
    """Return a shell script that scans with Trivy and Grype, then uploads results.

    Trivy and Grype scan the same target independently, so they are launched
    concurrently to cut wall-clock time. Running both in a single container also
    halves the number of ``docker run`` startups per image.

    The uploads are kept sequential on purpose. SecObserve creates the branch on
    first import via ``get_or_create`` and has no request-level transaction, so
    two concurrent uploads for a not-yet-seen tag could race on branch creation.
    Scanning dominates the runtime, so serialising the two uploads costs almost
    nothing.

    The existing per-scanner entrypoints are reused (with ``SO_UPLOAD=false`` so
    they only scan) to avoid duplicating the scanner invocation flags here.

    The script exits with a non-zero status if a scan or an upload failed. The
    upload scripts are run with ``sh -e``, because without it they report success
    even when the upload failed.
    """

    if upload_sbom:
        target = env.get("TARGET")
        return f'SO_FILE_NAME={target} sh -e "$(command -v file_upload_sbom.sh)"\n'

    # See _trivy_supports_os.
    trivy_parameters = (
        "FURTHER_PARAMETERS='--pkg-types library' " if trivy_library_only else ""
    )
    script = (
        "rc=0\n"
        "upload() {\n"
        '  SO_FILE_NAME="$1" SO_PARSER_NAME=CycloneDX '
        'sh -e "$(command -v file_upload_observations.sh)" '
        '|| { echo "ERROR: Uploading $1 failed"; rc=1; }\n'
        "}\n"
        "export TRIVY_NO_PROGRESS=true\n"
        f"{trivy_parameters}SO_UPLOAD=false REPORT_NAME={_TRIVY_REPORT} /entrypoints/entrypoint_trivy_{mode}.sh &\n"
        "trivy_pid=$!\n"
        f"SO_UPLOAD=false REPORT_NAME={_GRYPE_REPORT} /entrypoints/entrypoint_grype_{mode}.sh &\n"
        "grype_pid=$!\n"
        'wait "$trivy_pid" || { echo "ERROR: Trivy scan failed"; rc=1; }\n'
        'wait "$grype_pid" || { echo "ERROR: Grype scan failed"; rc=1; }\n'
        # A failed scan can leave an empty report behind, which SecObserve rejects.
        f"if [ -s {_TRIVY_REPORT} ]; then upload {_TRIVY_REPORT}; "
        'else echo "WARNING: no Trivy report to upload"; fi\n'
        f"if [ -s {_GRYPE_REPORT} ]; then upload {_GRYPE_REPORT}; "
        'else echo "WARNING: no Grype report to upload"; fi\n'
    )
    if advisory_report:
        # Written by _write_github_advisory_report before the container starts.
        script += (
            f"cp {advisory_report} {_GITHUB_ADVISORY_REPORT} && "
            f"upload {_GITHUB_ADVISORY_REPORT}\n"
        )
    script += 'exit "$rc"\n'

    return script


def _run_combined_scan(
    env: dict,
    mode: str,
    upload_sbom: Optional[bool] = False,
    advisory_report: str | None = None,
    trivy_library_only: bool = False,
) -> bool:
    """Run Trivy and Grype in a single container for one target, then upload.

    Returns whether the scans and uploads succeeded.
    """
    cmd = [
        "docker",
        "run",
        "--rm",
        "--entrypoint",
        "/bin/sh",
        "-v",
        "/tmp/stackable:/tmp",
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
    ]
    for key, value in env.items():
        cmd.extend(["-e", f"{key}={value}"])
    cmd.append(SECOBSERVE_SCANNER_IMAGE)
    cmd.extend(
        [
            "-c",
            _combined_scan_script(
                env, mode, upload_sbom, advisory_report, trivy_library_only
            ),
        ]
    )

    print(f"docker run (combined trivy+grype, {mode} mode) TARGET={env.get('TARGET')}")
    result = subprocess.run(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    print(result.stdout, end="")
    if result.returncode != 0:
        print(f"ERROR: The scanner container exited with {result.returncode}")
    return result.returncode == 0


def scan_sbom(
    secobserve_api_token: str,
    file_name: str,
    product_name: str,
    branch_name: str,
    upload_sbom: Optional[bool] = False,
) -> bool:
    """Scan a local SBOM file using Trivy and Grype in SBOM mode.

    The file must reside under /tmp/stackable/ so it is accessible inside the
    scanner container (which mounts that directory to /tmp). Returns whether the
    scans and uploads succeeded.
    """
    env = _build_base_env(secobserve_api_token, product_name, branch_name)
    env["TARGET"] = f"/tmp/{file_name}"
    return _run_combined_scan(env, "sbom", upload_sbom=upload_sbom)


_ARCH_SUFFIXES = ("-amd64", "-arm64")


def _filter_redundant_manifest_tags(tags: list[str]) -> list[str]:
    """Remove non-arch-specific tags when arch-specific variants exist.

    For example, if both "v4.5.1" and "v4.5.1-amd64" are present, the plain
    "v4.5.1" tag is dropped because the arch-specific tags already cover it.
    """
    arch_bases = {
        tag.removesuffix(suffix)
        for tag in tags
        for suffix in _ARCH_SUFFIXES
        if tag.endswith(suffix)
    }
    return [
        tag for tag in tags if tag not in arch_bases or tag.endswith(_ARCH_SUFFIXES)
    ]


def collect_additional_image_jobs(
    secobserve_api_token: str, release: str, upload_sbom: Optional[bool] = False
) -> list[ScanJob]:
    """Return the jobs scanning the images that are not part of the regular versioned Stackable release.

    For each image the Harbor API is queried for tags pushed within the last
    MAX_AGE_DAYS days.  If the API is unreachable the image is skipped with a
    warning; if individual artifacts lack push_time metadata their tags are
    included conservatively.

    Images configured with "helm_values_image" additionally get the tag deployed by
    the given release scanned, see get_deployed_sidecar_tags.
    """
    jobs: list[ScanJob] = []
    for image_config in ADDITIONAL_IMAGES:
        project = image_config["project"]
        repository = image_config["repository"]
        product_name = image_config["product_name"]

        helm_values_image = image_config.get("helm_values_image")
        deployed_tags = (
            get_deployed_sidecar_tags(helm_values_image, release)
            if helm_values_image
            else []
        )
        deployed_arch_tags = [
            f"{tag}{suffix}" for tag in deployed_tags for suffix in _ARCH_SUFFIXES
        ]

        print(f"Querying Harbor API for recent tags of {project}/{repository}...")
        result = get_harbor_tags(project, repository)

        if result is None:
            if not deployed_arch_tags:
                print(
                    f"WARNING: Harbor API unavailable for {project}/{repository}. "
                    "Skipping – re-run once the registry is reachable."
                )
                continue
            print(
                f"WARNING: Harbor API unavailable for {project}/{repository}, "
                "scanning the deployed tags only."
            )
            tags = deployed_arch_tags
        else:
            recent_tags, latest_tag = result
            if recent_tags:
                tags = _filter_redundant_manifest_tags(recent_tags)
                print(
                    f"Found {len(tags)} recent tag(s) for {project}/{repository}: {tags}"
                )
            elif latest_tag is not None:
                print(
                    f"No tags pushed within the last {MAX_AGE_DAYS} days for {project}/{repository}, "
                    "falling back to most recently pushed tag."
                )
                tags = [latest_tag]
            elif deployed_arch_tags:
                print(
                    f"No tagged artifacts found for {project}/{repository}, "
                    "scanning the deployed tags only."
                )
                tags = []
            else:
                print(
                    f"WARNING: No tagged artifacts found for {project}/{repository}, skipping."
                )
                continue

            for tag in deployed_arch_tags:
                if tag not in tags:
                    print(f"Adding deployed tag {tag} for {project}/{repository}")
                    tags.append(tag)

            # The fallback path returns a single tag without filtering, so an
            # arch-less tag can end up next to the arch-specific variants added
            # above. Re-run the filter over the union to drop it.
            tags = _filter_redundant_manifest_tags(tags)

        for tag in tags:
            image = f"{REGISTRY_URL}/{project}/{repository}:{tag}"
            jobs.append(
                ScanJob(
                    image,
                    functools.partial(
                        scan_image,
                        secobserve_api_token,
                        image,
                        product_name,
                        tag,
                        upload_sbom=upload_sbom,
                    ),
                    product_name,
                )
            )

    return jobs


def main():
    if len(sys.argv) < 3:
        print(
            "Usage:\n"
            "python main.py scan-release <secobserve_api_token> <release>\n"
            "or\n"
            "python main.py scan-latest <secobserve_api_token>\n"
            "or\n"
            "python main.py scan-image <secobserve_api_token> <image> <product_name> <product_version>\n"
            "\n"
            f"{_WORKERS_ENV} sets the number of parallel scans (default {_DEFAULT_WORKERS}).\n"
            f"{_SBOM_CACHE_ENV} sets the SBOM cache directory, an empty value disables it."
        )
        sys.exit(1)

    # Without this the output only shows up when the buffer is flushed, which on
    # CI means not at all if the job is cancelled.
    sys.stdout = _JobOutput(sys.stdout)

    shutil.rmtree("/tmp/stackable", ignore_errors=True)
    os.makedirs("/tmp/stackable/trivy_tmp", exist_ok=True)
    os.makedirs("/tmp/stackable/trivy_cache", exist_ok=True)
    os.makedirs("/tmp/stackable/grype_db_cache", exist_ok=True)

    # Dump the arguments to the console, with the API token in argv[2] left out.
    print([sys.argv[0], sys.argv[1], "<token>", *sys.argv[3:]])
    command = sys.argv[1]
    secobserve_api_token = sys.argv[2]
    upload_sbom = command == "upload-sbom-release"
    workers = _get_worker_count()

    # Scanning without being able to upload is pointless, and every upload would
    # only fail after running into connection timeouts.
    if not check_secobserve_reachable():
        print(f"ERROR: SecObserve at {SECOBSERVE_API_BASE_URL} is not reachable")
        sys.exit(1)

    jobs: list[ScanJob] = []
    releases: list[str] = []
    if command == "scan-image":
        image = sys.argv[3]
        jobs.append(
            ScanJob(
                image,
                functools.partial(
                    scan_image, secobserve_api_token, image, sys.argv[4], sys.argv[5]
                ),
                sys.argv[4],
            )
        )
    elif command == "scan-latest":
        # Scan the dev release plus the current and previous stable release lines.
        # The stable releases are discovered dynamically from the docker-images
        # git tags so the workflow does not need updating on every release.
        releases = [DEV_RELEASE] + get_latest_releases(2)
        print(f"Scanning releases: {releases}")
        for release in releases:
            jobs.extend(collect_release_jobs(secobserve_api_token, release))
    else:
        jobs = collect_release_jobs(
            secobserve_api_token, sys.argv[3], upload_sbom=upload_sbom
        )

    if not upload_sbom and not update_scanner_databases():
        print("ERROR: Could not download the Trivy and Grype databases")
        sys.exit(1)

    failed = run_jobs(_interleave_products(_deduplicate_jobs(jobs)), workers)
    if releases:
        prune_sbom_cache(releases)
    sys.exit(1 if failed else 0)


_WORKERS_ENV = "STACK_SCANNER_WORKERS"

# Most of the time of a scan is spent waiting for the registry, the transparency
# log and SecObserve, so the scans run in parallel. The number is kept low because
# every scan ends in an import into SecObserve.
_DEFAULT_WORKERS = 4


def _get_worker_count() -> int:
    value = os.environ.get(_WORKERS_ENV)
    if not value:
        return _DEFAULT_WORKERS
    try:
        workers = int(value)
    except ValueError:
        workers = 0
    if workers < 1:
        print(f"ERROR: {_WORKERS_ENV} must be a positive number, not {value!r}")
        sys.exit(1)
    return workers


def check_secobserve_reachable(attempts: int = 3, delay: int = 30) -> bool:
    """Check whether the SecObserve API answers at all.

    Any HTTP response counts, even an error status: only the connection matters.
    """
    for attempt in range(1, attempts + 1):
        request = urllib.request.Request(SECOBSERVE_API_BASE_URL)
        request.add_header("User-Agent", "stack-scanner")
        try:
            with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT):
                return True
        except urllib.error.HTTPError:
            return True
        except (urllib.error.URLError, OSError) as error:
            print(
                f"SecObserve is not reachable (attempt {attempt} of {attempts}): {error}"
            )
        if attempt < attempts:
            time.sleep(delay)
    return False


def _deduplicate_jobs(jobs: list[ScanJob]) -> list[ScanJob]:
    """Drop jobs that scan the same target as an earlier one.

    The additional images are collected for every release, and most of their tags
    are the same for all of them. Scanning a target twice would also upload it
    twice at the same time.
    """
    labels: set[str] = set()
    unique: list[ScanJob] = []
    for job in jobs:
        if job.label in labels:
            continue
        labels.add(job.label)
        unique.append(job)
    if len(unique) < len(jobs):
        print(f"Skipping {len(jobs) - len(unique)} job(s) that scan the same target")
    return unique


def _interleave_products(jobs: list[ScanJob]) -> list[ScanJob]:
    """Order the jobs so that the jobs of a product are spread out.

    SecObserve locks the product for the whole import, so parallel uploads to the
    same product wait for each other. The releases list the versions of a product
    next to each other, which would let the workers queue up on one product.
    """
    jobs_by_product: dict[str, list[ScanJob]] = {}
    for job in jobs:
        jobs_by_product.setdefault(job.product, []).append(job)
    return [
        job
        for jobs_of_round in itertools.zip_longest(*jobs_by_product.values())
        for job in jobs_of_round
        if job is not None
    ]


def run_jobs(jobs: list[ScanJob], workers: int) -> list[str]:
    """Run the jobs in parallel and return the labels of the failed ones."""
    print(f"Running {len(jobs)} job(s) with {workers} worker(s)")
    output = sys.stdout if isinstance(sys.stdout, _JobOutput) else None
    start = time.monotonic()

    def run(job: ScanJob) -> tuple[bool, float]:
        job_start = time.monotonic()
        with output.capture() if output else contextlib.nullcontext():
            print(f"========== {job.label}")
            try:
                succeeded = job.run()
            except Exception:
                # One broken job must not stop the others.
                print(f"ERROR: {job.label} failed:\n{traceback.format_exc()}")
                succeeded = False
        return succeeded, time.monotonic() - job_start

    failed: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {executor.submit(run, job): job for job in jobs}
        for done, future in enumerate(concurrent.futures.as_completed(futures), 1):
            job = futures[future]
            succeeded, duration = future.result()
            if not succeeded:
                failed.append(job.label)
            print(
                f"[{done}/{len(jobs)}] {'done' if succeeded else 'FAILED'}: "
                f"{job.label} ({duration:.0f} s)"
            )

    minutes = (time.monotonic() - start) / 60
    print(f"Ran {len(jobs)} job(s) in {minutes:.1f} min, {len(failed)} failed")
    for label in sorted(failed):
        print(f"FAILED: {label}")
    return failed


def _load_product_versions() -> dict[str, list[str]]:
    """Return a mapping of product image name to product versions.

    Older docker-images revisions configure products in ``conf.py``, newer ones in
    boil configuration files, so both sources are supported.
    """
    conf_py_path = "docker-images/conf.py"
    if os.path.exists(conf_py_path):
        print("Using conf.py based configuration")
        sys.path.insert(0, os.path.abspath("docker-images"))
        from image_tools.args import load_configuration

        config = load_configuration(conf_py_path)
        return {
            product["name"]: [
                version["product"] for version in product.get("versions", [])
            ]
            for product in config.products
        }

    print("Using boil based configuration")
    # boil >= 0.2.0 uses "image list", older versions use "show images"
    result = subprocess.run(
        ["cargo", "boil", "image", "list"],
        cwd="docker-images",
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        result = subprocess.run(
            ["cargo", "boil", "show", "images"],
            cwd="docker-images",
            capture_output=True,
            text=True,
        )
    if result.returncode != 0:
        print("Failed to get product versions:", result.stderr)
        sys.exit(1)

    return json.loads(result.stdout)


def _image_job(
    secobserve_api_token: str,
    image: str,
    product_name: str,
    branch_name: str,
    upload_sbom: Optional[bool] = False,
    release: str | None = None,
) -> ScanJob:
    return ScanJob(
        image,
        functools.partial(
            scan_image,
            secobserve_api_token,
            image,
            product_name,
            branch_name,
            upload_sbom,
            release,
        ),
        product_name,
    )


def collect_release_jobs(
    secobserve_api_token: str, release: str, upload_sbom: Optional[bool] = False
) -> list[ScanJob]:
    """Return the jobs scanning all operator and product images of a single SDP release.

    docker-images is checked out at the release to find its product images, so the
    releases have to be collected one after the other.
    """
    checkout = "main" if release == DEV_RELEASE else "tags/" + release

    subprocess.run(["git", "fetch", "--all"], cwd="docker-images")
    subprocess.run(["git", "checkout", checkout], cwd="docker-images")
    subprocess.run(["git", "pull"], cwd="docker-images")

    # The checkout just changed, so projects resolved for another release are stale.
    _image_projects.clear()

    operators = [
        "airflow",
        "commons",
        "druid",
        "hbase",
        "hdfs",
        "hive",
        "kafka",
        "listener",
        "nifi",
        "opa",
        "opensearch",
        "secret",
        "spark-k8s",
        "superset",
        "trino",
        "zookeeper",
    ]

    # Resolve the product images once, outside the arch loop, so that excluded and
    # unpublished products are reported a single time per release.
    products: list[tuple[str, str, str]] = []
    for product_name, versions in _load_product_versions().items():
        if _is_excluded(product_name):
            continue
        project = get_image_project(product_name)
        if not repository_exists(project, product_name):
            print(f"Skipping {product_name}: not published to {REGISTRY_URL}/{project}")
            continue
        products.extend((project, product_name, version) for version in versions)

    print(
        f"Collected {release}: {len(operators)} operator and "
        f"{len(products)} product image(s) per arch"
    )

    # Only the SBOMs of stable releases are cached, see _sbom_cache_dir. Release
    # candidates are left out, their tags are not known to be immutable.
    cached_release = release if _STABLE_RELEASE_RE.match(release) else None

    jobs: list[ScanJob] = []
    for arch in ["amd64", "arm64"]:
        for operator_name in operators:
            product_name = f"{operator_name}-operator"
            jobs.append(
                _image_job(
                    secobserve_api_token,
                    f"{REGISTRY_URL}/{SDP_PROJECT}/{product_name}:{release}-{arch}",
                    product_name,
                    f"{release}-{arch}",
                    upload_sbom,
                    cached_release,
                )
            )

        for project, product_name, version in products:
            product_version = f"{version}-stackable{release}"
            jobs.append(
                _image_job(
                    secobserve_api_token,
                    f"{REGISTRY_URL}/{project}/{product_name}:{product_version}-{arch}",
                    product_name,
                    f"{product_version}-{arch}",
                    upload_sbom,
                    cached_release,
                )
            )

    # Scan additional infrastructure/third-party images using Harbor API tag discovery.
    # This runs once (not per-arch) because tags from Harbor include the arch suffix
    # already or are arch-agnostic manifests.
    jobs.extend(
        collect_additional_image_jobs(
            secobserve_api_token, release, upload_sbom=upload_sbom
        )
    )

    # Scan the SBOMs published as GitHub release assets (stackablectl, the ODBC
    # drivers). Only run for the dev release to avoid redundant scans when
    # multiple releases are processed in the same workflow run: these projects
    # are versioned independently of the SDP release.
    if release == DEV_RELEASE:
        jobs.extend(
            collect_github_release_sbom_jobs(
                secobserve_api_token, upload_sbom=upload_sbom
            )
        )

    return jobs


# CPE vendor and product of the products whose CVEs are often published without a
# package, keyed by product image name.
#
# Many CVEs of these products are published with a CPE of the product as a whole,
# such as "apache:nifi", and without any Maven or PyPI package, so neither Trivy
# nor Grype match them against the SBOM:
#
# - The SBOMs of the Java product images only list the jars a product consists
#   of, with CPEs that Syft derives from the jar names, such as
#   "apache:nifi-framework-core".
# - The Python products are listed as PyPI packages, such as "apache-airflow", but
#   only the CVEs that are mapped to that package are matched.
#
# A component for the product itself is therefore added to the SBOM before
# scanning, see _add_product_component. CVEs that are also mapped to a package are
# then reported twice, once for the package and once for the product component.
# This is accepted, reporting a CVE twice is better than missing it.
#
# Only Grype reports these CVEs, Trivy does not match CPEs. Grype's CPE matching is
# disabled for Java, Python and Go packages by default, so the component uses a
# generic purl, which Grype matches by CPE.
#
# The pairs are the ones the NVD uses for the products. Apache Omid has no CVEs
# yet, "apache:omid" follows the naming the Apache CNA uses for all its projects.
#
# The CVEs of OPA are all mapped to its Go module so far, OPA is only listed to
# also catch future ones that are not.
_PRODUCT_CPES = {
    "airflow": [("apache", "airflow")],
    "druid": [("apache", "druid")],
    "hadoop": [("apache", "hadoop")],
    "hbase": [("apache", "hbase")],
    "hive": [("apache", "hive")],
    "kafka": [("apache", "kafka")],
    "nifi": [("apache", "nifi")],
    "omid": [("apache", "omid")],
    "opa": [("openpolicyagent", "open_policy_agent")],
    # CVEs of OpenSearch were published under both vendors.
    "opensearch": [("amazon", "opensearch"), ("linuxfoundation", "opensearch")],
    "spark-k8s": [("apache", "spark")],
    "superset": [("apache", "superset")],
    "trino": [("trino", "trino")],
    "zookeeper": [("apache", "zookeeper")],
}

# Product image tags are "<product version>-stackable<release>[-<arch>]".
_PRODUCT_VERSION_RE = re.compile(r"^(.+?)-stackable")


def _add_product_component(sbom: dict, product_name: str, branch_name: str) -> None:
    """Add a component for the product itself to the SBOM of a product image.

    See _PRODUCT_CPES for why this is needed. The component carries the upstream
    product version, so patches Stackable backported are not taken into account
    and CVEs fixed by them still have to be assessed in SecObserve.
    """
    cpes = _PRODUCT_CPES.get(product_name)
    if cpes is None:
        return

    match = _PRODUCT_VERSION_RE.match(branch_name)
    if match is None:
        print(
            f"WARNING: Can't determine the {product_name} version from {branch_name}, "
            "not adding a product component"
        )
        return
    version = match.group(1)

    cpe23s = [
        f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
        for vendor, product in cpes
    ]
    vendor, product = cpes[0]
    print(f"Adding product component {vendor}:{product}@{version}")
    sbom.setdefault("components", []).append(
        {
            "type": "application",
            "bom-ref": f"stack-scanner-product-{product_name}",
            "name": product,
            "version": version,
            "purl": f"pkg:generic/{vendor}/{product}@{urllib.parse.quote(version)}",
            "cpe": cpe23s[0],
            # Syft, which Grype uses to read the SBOM, takes additional CPEs from
            # these properties.
            "properties": [{"name": "syft:cpe23", "value": cpe} for cpe in cpe23s[1:]],
        }
    )


# GitHub repositories whose security advisories are checked, keyed by the purl
# (without version and qualifiers) of the SBOM component they apply to.
#
# Some projects publish advisories only on their GitHub repository, without a
# package of a package registry, because the project is not published to one. Such
# advisories never reach GitHub's global advisory database, and the NVD often does
# not assign a CPE to them, so neither Trivy nor Grype report them. OpenSearch
# Dashboards and its plugins are the main example, see
# _write_github_advisory_report.
_GITHUB_ADVISORY_REPOSITORIES = {
    "pkg:golang/github.com/open-policy-agent/opa": "open-policy-agent/opa",
    "pkg:maven/io.trino/trino-server": "trinodb/trino",
    "pkg:maven/org.opensearch/opensearch": "opensearch-project/OpenSearch",
    "pkg:npm/opensearch-dashboards": "opensearch-project/OpenSearch-Dashboards",
    # The plugins bundled with OpenSearch Dashboards. Each one publishes its
    # advisories on its own repository, and its package name differs from the
    # repository name.
    "pkg:npm/anomaly-detection-dashboards": "opensearch-project/anomaly-detection-dashboards-plugin",
    "pkg:npm/assistant-dashboards": "opensearch-project/dashboards-assistant",
    "pkg:npm/customImportMap": "opensearch-project/dashboards-maps",
    "pkg:npm/dashboards-flow-framework": "opensearch-project/dashboards-flow-framework",
    "pkg:npm/ml-commons-dashboards": "opensearch-project/ml-commons-dashboards",
    "pkg:npm/notifications-dashboards": "opensearch-project/dashboards-notifications",
    "pkg:npm/observability-dashboards": "opensearch-project/dashboards-observability",
    "pkg:npm/opensearch-alerting-dashboards": "opensearch-project/alerting-dashboards-plugin",
    "pkg:npm/opensearch_index_management_dashboards": "opensearch-project/index-management-dashboards-plugin",
    "pkg:npm/opensearch_query_insights_dashboards": "opensearch-project/query-insights-dashboards",
    "pkg:npm/opensearch-query-workbench": "opensearch-project/dashboards-query-workbench",
    "pkg:npm/opensearch_security_analytics_dashboards": "opensearch-project/security-analytics-dashboards-plugin",
    "pkg:npm/opensearch-security-dashboards": "opensearch-project/security-dashboards-plugin",
    "pkg:npm/reports-dashboards": "opensearch-project/dashboards-reporting",
    "pkg:npm/searchRelevanceDashboards": "opensearch-project/dashboards-search-relevance",
    # The plugins bundled with OpenSearch. Many of their advisories list a Maven
    # package but still did not reach GitHub's global advisory database.
    "pkg:maven/org.opensearch.plugin/repository-azure": "opensearch-project/OpenSearch",
    "pkg:maven/org.opensearch.plugin/telemetry-otel": "opensearch-project/OpenSearch",
    "pkg:maven/org.opensearch/opensearch-alerting": "opensearch-project/alerting",
    "pkg:maven/org.opensearch/opensearch-anomaly-detection": "opensearch-project/anomaly-detection",
    "pkg:maven/org.opensearch/opensearch-asynchronous-search": "opensearch-project/asynchronous-search",
    "pkg:maven/org.opensearch/opensearch-cross-cluster-replication": "opensearch-project/cross-cluster-replication",
    "pkg:maven/org.opensearch/opensearch-custom-codecs": "opensearch-project/custom-codecs",
    "pkg:maven/org.opensearch/opensearch-flow-framework": "opensearch-project/flow-framework",
    "pkg:maven/org.opensearch/opensearch-geospatial": "opensearch-project/geospatial",
    "pkg:maven/org.opensearch/opensearch-index-management": "opensearch-project/index-management",
    "pkg:maven/org.opensearch/opensearch-job-scheduler": "opensearch-project/job-scheduler",
    "pkg:maven/org.opensearch/opensearch-knn": "opensearch-project/k-NN",
    "pkg:maven/org.opensearch/opensearch-ml": "opensearch-project/ml-commons",
    "pkg:maven/org.opensearch/opensearch-neural-search": "opensearch-project/neural-search",
    "pkg:maven/org.opensearch/opensearch-notifications": "opensearch-project/notifications",
    "pkg:maven/org.opensearch/opensearch-notifications-core": "opensearch-project/notifications",
    "pkg:maven/org.opensearch/opensearch-observability": "opensearch-project/observability",
    "pkg:maven/org.opensearch/opensearch-reports-scheduler": "opensearch-project/reporting",
    "pkg:maven/org.opensearch/opensearch-search-relevance": "opensearch-project/search-relevance",
    "pkg:maven/org.opensearch/opensearch-security": "opensearch-project/security",
    "pkg:maven/org.opensearch/opensearch-security-analytics": "opensearch-project/security-analytics",
    "pkg:maven/org.opensearch/opensearch-skills": "opensearch-project/skills",
    "pkg:maven/org.opensearch/opensearch-system-templates": "opensearch-project/opensearch-system-templates",
    "pkg:maven/org.opensearch/opensearch-ubi": "opensearch-project/user-behavior-insights",
    "pkg:maven/org.opensearch/query-insights": "opensearch-project/query-insights",
    # Syft can't read the Maven coordinates of some plugin jars and derives them
    # from the file name instead.
    "pkg:maven/opensearch-security-spi/opensearch-security-spi": "opensearch-project/security",
    "pkg:maven/opensearch-sql/opensearch-sql": "opensearch-project/sql",
    "pkg:maven/prometheus-exporter/prometheus-exporter": "opensearch-project/opensearch-prometheus-exporter",
    # Bundled with the skills plugin.
    "pkg:maven/org.opensearch/opensearch-sql-thin": "opensearch-project/sql",
}

# The plugin directories of OpenSearch and OpenSearch Dashboards. A plugin
# directory without any component mapped in _GITHUB_ADVISORY_REPOSITORIES is
# reported, so a newly bundled plugin is not silently left unchecked.
_OPENSEARCH_PLUGIN_DIRECTORY_RE = re.compile(
    r"/opensearch-(?:dashboards-)?\d[^/]*/plugins/([^/]+)/"
)

_GITHUB_ADVISORY_REPORT = "github_advisories.json"
_GITHUB_ADVISORY_SCANNER = "stack_scanner GitHub repository advisories"

# The leading numeric part of a version, e.g. "1.16.2" of "v1.16.2-stackable26.11.0".
_VERSION_RE = re.compile(r"v?(\d+(?:\.\d+)*)")
_CONSTRAINT_RE = re.compile(r"(>=|=>|<=|=<|==|>|<|=)?\s*(v?\d[^\s,]*)")
_INTERVAL_RE = re.compile(r"^([\[(])\s*([^,\s]*)\s*,\s*([^,\s]*)\s*([\])])$")

_github_advisory_cache: dict[str, list[dict] | None] = {}
# Held while fetching, so parallel scans don't request the same repository several
# times, which matters for the rate limit without a GITHUB_TOKEN.
_github_advisory_lock = threading.Lock()


def _parse_version(text: str) -> tuple[int, ...] | None:
    match = _VERSION_RE.match(text.strip())
    if match is None:
        return None
    return tuple(int(part) for part in match.group(1).split("."))


def _compare_versions(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    """Compare two versions, padding the shorter one with zeros."""
    length = max(len(left), len(right))
    left = left + (0,) * (length - len(left))
    right = right + (0,) * (length - len(right))
    return (left > right) - (left < right)


def _parse_version_range(
    text: str,
) -> list[list[tuple[str, tuple[int, ...]]]] | None:
    """Parse the vulnerable version range of a GitHub repository advisory.

    Advisories without a package ecosystem have a free text range, so several
    notations are supported: ">= 3.0.0, < 3.8.0", "< 3.4", "[439, 480)" and
    alternatives separated by ";". The result is a list of alternatives, each a list
    of (operator, version) constraints that all have to hold. None is returned if
    the range can't be parsed.
    """
    alternatives: list[list[tuple[str, tuple[int, ...]]]] = []
    for alternative in re.split(r";|\|\|", text):
        alternative = alternative.strip()
        if not alternative:
            continue

        interval = _INTERVAL_RE.match(alternative)
        if interval is not None:
            lower_bracket, lower, upper, upper_bracket = interval.groups()
            constraints = []
            if lower:
                lower_version = _parse_version(lower)
                if lower_version is None:
                    return None
                constraints.append(
                    (">=" if lower_bracket == "[" else ">", lower_version)
                )
            if upper:
                upper_version = _parse_version(upper)
                if upper_version is None:
                    return None
                constraints.append(
                    ("<=" if upper_bracket == "]" else "<", upper_version)
                )
            alternatives.append(constraints)
            continue

        # A comma separated part can hold several constraints separated by spaces,
        # e.g. ">= 3.0.0 < 3.7.0".
        parts: list[list[tuple[str, tuple[int, ...]]]] = []
        for part in alternative.split(","):
            part = part.strip()
            part_constraints = []
            position = 0
            for match in _CONSTRAINT_RE.finditer(part):
                if part[position : match.start()].strip():
                    return None
                operator = {"=>": ">=", "=<": "<=", "==": "=", None: "="}.get(
                    match.group(1), match.group(1)
                )
                version = _parse_version(match.group(2))
                if version is None:
                    return None
                part_constraints.append((operator, version))
                position = match.end()
            if not part_constraints or part[position:].strip():
                return None
            parts.append(part_constraints)

        # Some advisories list the bounds of several release lines separated by
        # commas, e.g. "<1.3.14.0, <2.11.1.0" or "< 2.19.6, >= 3.0.0 < 3.7.0". Those
        # can't all hold at once, so each part is treated as an alternative of its
        # own instead. This may report a version between the release lines, which is
        # better than missing one.
        constraints = [constraint for part in parts for constraint in part]
        upper_bounds = [c for c in constraints if c[0] in ("<", "<=")]
        lower_bounds = [c for c in constraints if c[0] in (">", ">=")]
        if len(upper_bounds) > 1 or len(lower_bounds) > 1:
            alternatives.extend(parts)
        else:
            alternatives.append(constraints)

    return alternatives or None


def _version_in_range(
    version: tuple[int, ...], alternatives: list[list[tuple[str, tuple[int, ...]]]]
) -> bool:
    checks = {
        "<": lambda result: result < 0,
        "<=": lambda result: result <= 0,
        ">": lambda result: result > 0,
        ">=": lambda result: result >= 0,
        "=": lambda result: result == 0,
    }
    return any(
        all(
            checks[operator](_compare_versions(version, bound))
            for operator, bound in constraints
        )
        for constraints in alternatives
    )


def _is_affected(version: tuple[int, ...], vulnerability: dict) -> bool:
    """Check whether a version is affected by one package entry of an advisory.

    Some advisories give a range without an upper bound, such as ">= 0.33.1" with
    "0.37.2" as patched version. A version at or above the highest patched version
    is therefore never reported. A range that can't be parsed is reported as
    affected, so the advisory can be assessed instead of being missed.
    """
    patched_versions = [
        patched
        for patched in (
            _parse_version(match)
            for match in re.findall(
                r"\d+(?:\.\d+)*", vulnerability.get("patched_versions") or ""
            )
        )
        if patched is not None
    ]
    if patched_versions and _compare_versions(version, max(patched_versions)) >= 0:
        return False

    version_range = vulnerability.get("vulnerable_version_range") or ""
    alternatives = _parse_version_range(version_range)
    if alternatives is None:
        print(f"WARNING: Can't parse the version range {version_range!r}")
        return True
    return _version_in_range(version, alternatives)


def _get_github_advisories(repository: str) -> list[dict] | None:
    """Fetch the published security advisories of a GitHub repository, or None on failure.

    The advisories are cached, so each repository is only requested once per run.
    A GITHUB_TOKEN environment variable is used if set, without one GitHub allows
    60 requests per hour.
    """
    with _github_advisory_lock:
        return _fetch_github_advisories(repository)


def _fetch_github_advisories(repository: str) -> list[dict] | None:
    if repository in _github_advisory_cache:
        return _github_advisory_cache[repository]

    advisories: list[dict] | None = []
    page = 1
    while advisories is not None:
        url = (
            f"https://api.github.com/repos/{repository}/security-advisories"
            f"?state=published&per_page=100&page={page}"
        )
        request = urllib.request.Request(url)
        request.add_header("Accept", "application/vnd.github+json")
        request.add_header("User-Agent", "stack-scanner")
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            request.add_header("Authorization", f"Bearer {token}")

        try:
            with urllib.request.urlopen(request, timeout=_HTTP_TIMEOUT) as response:
                page_advisories = json.load(response)
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
            print(f"Failed to fetch the advisories of {repository}: {error}")
            advisories = None
            break

        advisories.extend(page_advisories)
        if len(page_advisories) < 100:
            break
        page += 1

    if advisories is not None:
        advisories = [a for a in advisories if not a.get("withdrawn_at")]
    _github_advisory_cache[repository] = advisories
    return advisories


def _purl_without_version(purl: str) -> str:
    return purl.split("?", 1)[0].split("#", 1)[0].rsplit("@", 1)[0]


def _advisory_to_vulnerability(
    advisory: dict, bom_ref: str, component_name: str, patched_versions: list[str]
) -> dict:
    """Convert a GitHub repository advisory to a CycloneDX vulnerability."""
    ratings: list[dict] = [
        {
            "source": {"name": "GitHub"},
            "severity": advisory.get("severity") or "unknown",
        }
    ]
    cvss_severities = advisory.get("cvss_severities") or {}
    for key, method in (("cvss_v3", "CVSSv3"), ("cvss_v4", "CVSSv4")):
        cvss = cvss_severities.get(key) or {}
        if cvss.get("score") and cvss.get("vector_string"):
            if cvss["vector_string"].startswith("CVSS:3.1/"):
                method = "CVSSv31"
            ratings.append(
                {
                    "source": {"name": "GitHub"},
                    "method": method,
                    "score": cvss["score"],
                    "vector": cvss["vector_string"],
                }
            )

    ghsa_id = advisory["ghsa_id"]
    vulnerability = {
        "id": advisory.get("cve_id") or ghsa_id,
        "source": {"name": "GitHub", "url": advisory.get("html_url")},
        "references": [{"id": ghsa_id, "source": {"name": "GitHub"}}],
        "ratings": ratings,
        "cwes": [
            int(cwe_id.removeprefix("CWE-"))
            for cwe_id in advisory.get("cwe_ids") or []
            if cwe_id.removeprefix("CWE-").isdigit()
        ],
        "description": advisory.get("summary") or "",
        "detail": advisory.get("description") or "",
        "advisories": [{"url": advisory.get("html_url")}],
        "affects": [{"ref": bom_ref}],
    }
    if patched_versions:
        vulnerability["recommendation"] = (
            f"Upgrade {component_name} to version {', '.join(patched_versions)}"
        )
    return vulnerability


def _write_github_advisory_report(sbom: dict, report_path: str) -> bool:
    """Check the SBOM against GitHub repository advisories and write a CycloneDX report.

    See _GITHUB_ADVISORY_REPOSITORIES for why this is needed. Each component whose
    purl is mapped to a repository is checked against the advisories of that
    repository, comparing the leading numeric part of its version. So patches
    Stackable backported are not taken into account.

    Returns whether a report was written. No report is written if the SBOM has no
    mapped component, or if the advisories of a repository could not be fetched: an
    incomplete report would resolve the findings of the missing repository in
    SecObserve.
    """
    components = []
    vulnerabilities = []
    checked: set[tuple[str, tuple[int, ...]]] = set()
    plugin_directories: set[str] = set()
    checked_plugin_directories: set[str] = set()

    for component in sbom.get("components", []):
        purl = component.get("purl") or ""
        repository = _GITHUB_ADVISORY_REPOSITORIES.get(_purl_without_version(purl))

        location = next(
            (
                p.get("value", "")
                for p in component.get("properties", [])
                if p.get("name") == "syft:location:0:path"
            ),
            "",
        )
        plugin_directory = _OPENSEARCH_PLUGIN_DIRECTORY_RE.search(location)
        if plugin_directory is not None:
            plugin_directories.add(plugin_directory.group(1))

        if repository is None:
            continue

        # Plugins built by Stackable, such as the security plugin, are listed with
        # the location of their own SBOM instead of the plugin directory, so a
        # directory also counts as checked if a mapped component has its name.
        if plugin_directory is not None:
            checked_plugin_directories.add(plugin_directory.group(1))
        checked_plugin_directories.add(component.get("name") or "")

        version = _parse_version(component.get("version") or "")
        if version is None:
            print(f"WARNING: Can't parse the version of {purl}, not checking it")
            continue

        # Several components of the same project and version, such as the main
        # module and a dependency on it, would report each advisory twice.
        if (repository, version) in checked:
            continue
        checked.add((repository, version))

        advisories = _get_github_advisories(repository)
        if advisories is None:
            print(
                f"WARNING: Not uploading GitHub advisories, the advisories of "
                f"{repository} could not be fetched"
            )
            return False

        bom_ref = component.get("bom-ref") or f"stack-scanner-advisory-{purl}"
        components.append({**component, "bom-ref": bom_ref})
        for advisory in advisories:
            affected_entries = [
                vulnerability
                for vulnerability in advisory.get("vulnerabilities") or []
                if _is_affected(version, vulnerability)
            ]
            if not affected_entries:
                continue
            patched_versions = sorted(
                {
                    entry["patched_versions"].strip()
                    for entry in affected_entries
                    if (entry.get("patched_versions") or "").strip()
                }
            )
            print(
                f"{purl} is affected by {advisory.get('cve_id') or advisory['ghsa_id']} "
                f"of {repository}"
            )
            vulnerabilities.append(
                _advisory_to_vulnerability(
                    advisory, bom_ref, component.get("name") or "", patched_versions
                )
            )

    for plugin_directory in sorted(plugin_directories - checked_plugin_directories):
        print(
            f"WARNING: The plugin directory {plugin_directory} has no component with a "
            "GitHub repository in _GITHUB_ADVISORY_REPOSITORIES, its advisories are "
            "not checked"
        )

    if not components:
        return False

    # The other components and the dependency graph of the SBOM are included, so
    # SecObserve can show the dependency path of the affected components.
    affected_refs = {component["bom-ref"] for component in components}
    components += [
        component
        for component in sbom.get("components", [])
        if component.get("bom-ref") and component["bom-ref"] not in affected_refs
    ]

    report = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": _GITHUB_ADVISORY_SCANNER}
                ]
            },
            # The image the SBOM belongs to, so SecObserve shows the findings for
            # the same image as the ones of Trivy and Grype.
            "component": sbom.get("metadata", {}).get("component", {}),
        },
        "components": components,
        "dependencies": sbom.get("dependencies", []),
        "vulnerabilities": vulnerabilities,
    }
    with open(report_path, "w") as f:
        json.dump(report, f)
    return True


def _split_image(image: str) -> tuple[str, str, str] | None:
    """Split "oci.stackable.tech/<project>/<repository>:<tag>" into its parts.

    Returns None for images of other registries and for references without a tag.
    """
    name = image.removeprefix(f"{REGISTRY_URL}/")
    if name == image or "@" in name:
        return None
    name, separator, tag = name.rpartition(":")
    project, _, repository = name.partition("/")
    if not separator or not repository or "/" in tag:
        return None
    return project, repository, tag


def get_image_digest(image: str) -> str | _NotFound | None:
    """Return the digest an image tag points to.

    Returns NOT_FOUND if the image is not published, and None if the digest can't
    be determined, for example because the image is hosted by another registry.
    """
    parts = _split_image(image)
    if parts is None:
        return None
    project, repository, tag = parts

    path = (
        f"/projects/{project}/repositories/{urllib.parse.quote(repository, safe='')}"
        f"/artifacts/{urllib.parse.quote(tag, safe='')}"
    )
    result = harbor_api_request(
        path,
        {
            "with_tag": "false",
            "with_label": "false",
            "with_scan_overview": "false",
            "with_accessory": "false",
        },
    )
    if result is NOT_FOUND:
        return NOT_FOUND
    if isinstance(result, dict) and isinstance(result.get("digest"), str):
        return result["digest"]
    return None


_SBOM_CACHE_ENV = "STACK_SCANNER_SBOM_CACHE"


def _sbom_cache_dir() -> str | None:
    """Return the directory SBOMs are cached in, or None if caching is disabled.

    Only the SBOMs of stable release images are cached, in a directory per release.
    Their tags are immutable in Harbor, so the SBOM of a tag never changes. The
    dev images change all the time, so their SBOMs are not worth caching.
    """
    configured = os.environ.get(_SBOM_CACHE_ENV)
    if configured is not None:
        return configured or None
    cache_home = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return os.path.join(cache_home, "stack_scanner", "sboms")


def _sbom_cache_path(release: str | None, image: str) -> str | None:
    """Return the path the SBOM of a stable release image is cached at.

    Returns None if the image does not belong to a stable release, or if caching
    is disabled.
    """
    cache_dir = _sbom_cache_dir()
    if release is None or cache_dir is None:
        return None
    file_name = re.sub(r"[^A-Za-z0-9._-]", "_", image)
    return os.path.join(cache_dir, release, f"{file_name}.json.gz")


def _read_cached_sbom(cache_path: str) -> dict | None:
    try:
        with gzip.open(cache_path, "rt") as cache_file:
            sbom = json.load(cache_file)
    except FileNotFoundError:
        return None
    except (OSError, EOFError, ValueError) as error:
        print(f"WARNING: Ignoring the unreadable cached SBOM {cache_path}: {error}")
        return None

    print(f"Using the cached SBOM {cache_path}")
    return sbom


def _write_cached_sbom(cache_path: str, sbom: dict) -> None:
    os.makedirs(os.path.dirname(cache_path), exist_ok=True)
    # Written under a temporary name first, so a reader never sees a partial file.
    temporary_path = f"{cache_path}.{threading.get_ident()}.tmp"
    with gzip.open(temporary_path, "wt") as cache_file:
        json.dump(sbom, cache_file)
    os.replace(temporary_path, cache_path)


def prune_sbom_cache(releases: list[str]) -> None:
    """Remove the cached SBOMs of every release but the given ones."""
    cache_dir = _sbom_cache_dir()
    if cache_dir is None or not os.path.isdir(cache_dir):
        return

    for entry in os.scandir(cache_dir):
        if entry.name in releases:
            continue
        print(f"Removing the cached SBOMs of {entry.name}, it is not scanned anymore")
        if entry.is_dir(follow_symlinks=False):
            shutil.rmtree(entry.path)
        else:
            os.remove(entry.path)


def _get_verified_sbom(image: str, digest: str | None) -> dict | None:
    """Return the CycloneDX SBOM attested for an image, or None if there is none.

    The image is verified by digest if it is known, so the SBOM belongs to exactly
    the image the digest was looked up for.
    """
    if digest is not None:
        parts = _split_image(image)
        if parts is not None:
            project, repository, _ = parts
            image = f"{REGISTRY_URL}/{project}/{repository}@{digest}"

    extract_sbom_cmd = [
        "cosign",
        "verify-attestation",
        "--type",
        "cyclonedx",
        "--certificate-identity-regexp",
        "^https://github.com/stackabletech/.+/.github/workflows/.+@.+",
        "--certificate-oidc-issuer",
        "https://token.actions.githubusercontent.com",
        image,
    ]
    print(" ".join(extract_sbom_cmd))

    result = subprocess.run(
        extract_sbom_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )
    if result.returncode != 0:
        return None

    cosign_output = json.loads(result.stdout.decode("utf-8"))
    payload = base64.b64decode(cosign_output["payload"]).decode("utf-8")
    return json.loads(payload)["predicate"]


def _trivy_supports_os(sbom: dict) -> bool:
    """Check whether Trivy can scan the OS packages listed in an SBOM.

    Trivy can't scan the OS packages of RHEL 10 and later, which UBI 10 is based
    on: the whole scan fails with "unable to find CPE indices", see
    https://github.com/aquasecurity/trivy-db/issues/435. Such SBOMs are scanned for
    the libraries only, and Grype covers the OS packages.
    """
    for component in sbom.get("components", []):
        if component.get("type") != "operating-system" or component.get("name") not in (
            "redhat",
            "rhel",
        ):
            continue
        version = _parse_version(component.get("version") or "")
        if version is not None and version[0] >= 10:
            return False
    return True


# Scans in image mode pull the image and may download the Trivy Java database,
# which the other scans don't need. Only a few images have no SBOM, so these
# scans run one at a time instead of downloading in parallel.
_IMAGE_MODE_LOCK = threading.Lock()


def scan_image(
    secobserve_api_token: str,
    image: str,
    product_name: str,
    branch_name: str,
    upload_sbom: Optional[bool] = False,
    release: str | None = None,
) -> bool:
    """Scan an image and upload the results to SecObserve.

    The image is scanned through its SBOM if it has one, and directly otherwise.
    Returns whether the scans and uploads succeeded. An image that is not
    published is skipped, which does not count as a failure.

    release is the stable release the image belongs to, if any. The SBOMs of those
    images are cached, see _sbom_cache_dir. A cached SBOM also saves looking up
    the digest.
    """
    cache_path = _sbom_cache_path(release, image)
    sbom = _read_cached_sbom(cache_path) if cache_path is not None else None

    if sbom is None:
        digest = get_image_digest(image)
        if digest is NOT_FOUND:
            print(f"WARNING: Skipping {image}: not published to {REGISTRY_URL}")
            return True
        sbom = _get_verified_sbom(image, digest if isinstance(digest, str) else None)
        if sbom is not None and cache_path is not None:
            _write_cached_sbom(cache_path, sbom)

    if sbom is None and upload_sbom:
        print("No SBOM found, nothing to upload")
        return True

    env = _build_base_env(secobserve_api_token, product_name, branch_name)

    if sbom is None:
        print("No SBOM found, falling back to image mode")
        env["TARGET"] = image
        env["TRIVY_SKIP_JAVA_DB_UPDATE"] = "false"
        with _IMAGE_MODE_LOCK:
            return _run_combined_scan(env, "image")

    # Required workaround for Trivy to recognize the OS
    for component in sbom.get("components", []):
        if (
            component.get("type") == "operating-system"
            and component.get("name") == "rhel"
        ):
            component["name"] = "redhat"

    trivy_library_only = not _trivy_supports_os(sbom)
    if trivy_library_only:
        print(
            "Trivy can't scan the OS packages of RHEL 10, scanning only the libraries"
        )

    with _job_directory() as (job_dir, container_job_dir):
        advisory_report = None
        if not upload_sbom and _write_github_advisory_report(
            sbom, f"{job_dir}/{_GITHUB_ADVISORY_REPORT}"
        ):
            advisory_report = f"{container_job_dir}/{_GITHUB_ADVISORY_REPORT}"

        _add_product_component(sbom, product_name, branch_name)

        with open(f"{job_dir}/bom.json", "w") as f:
            json.dump(sbom, f)

        env["TARGET"] = f"{container_job_dir}/bom.json"
        return _run_combined_scan(
            env, "sbom", upload_sbom, advisory_report, trivy_library_only
        )


if __name__ == "__main__":
    main()
