"""Production-class provenance of the live drives.

Every drive that names the broker image in a result also executes that image's own production classes:
`/opt/bgow/classes` leads the class path, the JVM refuses to start the drive otherwise, and the JVM logs the
source of every class it loads. A drive result is accepted only if (1) every `bg.openwallet.infra.keys` class
came from the image, from the mounted test classes, or is one of the few production-source classes the image
deliberately does not ship, and (2) the class-tree digest printed by the JVM equals an independent digest of the
image's own `/opt/bgow/classes`, taken with `docker cp` from the exact image the result cites.
"""
import hashlib
import io
import os
import re
import secrets
import subprocess
import tarfile

CLASS_PATH = "/opt/bgow/classes:/opt/probe/main:/opt/probe/raw:/opt/probe/test:/opt/bgow/lib/kotlin-stdlib.jar"
# Logs `<class> source: <location>` for every loaded class to stdout (no decorations).
CLASS_LOG_FLAG = "-Xlog:class+load=info:stdout:none"
IMAGE_CLASSES = "file:/opt/bgow/classes/"
TEST_CLASSES = "file:/opt/probe/test/"
# Production-source classes the Dockerfile leaves out of the image (Broker.kt: the in-process test backend, whose
# absence is checked at build time; and the software SVID issuer it needs). They may load from the mounted working
# build, nothing else may.
NOT_SHIPPED = re.compile(r"bg\.openwallet\.infra\.keys\.(BrokerKt|Der|KeyMaterial|StoredKey|TypedKeyBroker|WorkloadSvidIssuer"
                         r"|IssuedWorkloadIdentity|WorkloadSvidLeafProfile|WorkloadX509)(\$.*)?")
_MARKER = re.compile(r"^IMAGE_PRODUCTION_CLASSES_SHA256=([0-9a-f]{64})$", re.M)
_LOADED = re.compile(r"^(bg\.openwallet\.infra\.keys\.\S+) source: (\S+)$", re.M)


def image_class_digest(*outputs: str) -> str:
    digests = {found for text in outputs for found in _MARKER.findall(text)}
    if len(digests) != 1:
        raise RuntimeError("shipped-image production class digest is missing or inconsistent")
    return digests.pop()


def require_image_sources(*outputs: str) -> None:
    """Every keys-package class the JVM loaded came from where the provenance claim says it may."""
    seen = 0
    for text in outputs:
        loaded = dict(_LOADED.findall(text))
        for name, source in loaded.items():
            seen += 1
            if not source.startswith("file:"):
                # A JVM-generated hidden class (a lambda) names its host class as its source.
                source = loaded.get(source, source)
            if source not in (IMAGE_CLASSES, TEST_CLASSES) and not (
                    source == "file:/opt/probe/main/" and NOT_SHIPPED.fullmatch(name)):
                raise RuntimeError(f"{name} was loaded from {source}, not from the shipped image classes")
    if not seen:
        raise RuntimeError("the JVM class-load log is missing")


def image_tree_sha256(image: str) -> str:
    """Digest of the image's own /opt/bgow/classes: sorted relative paths, each with the SHA-256 of its bytes."""
    name = "bgow-classes-" + secrets.token_hex(4)
    created = subprocess.run(["docker", "create", "--name", name, image], capture_output=True, text=True)
    if created.returncode:
        raise RuntimeError("cannot create the class-provenance container")
    try:
        copied = subprocess.run(["docker", "cp", f"{name}:/opt/bgow/classes", "-"], capture_output=True)
        if copied.returncode:
            raise RuntimeError("cannot copy the image's production classes")
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
    files = {}
    with tarfile.open(fileobj=io.BytesIO(copied.stdout)) as archive:
        for member in archive:
            if member.isfile():
                relative = member.name.removeprefix("classes/")
                files[relative] = hashlib.sha256(archive.extractfile(member).read()).digest()
    total = hashlib.sha256()
    for relative in sorted(files):
        total.update(relative.encode("utf-8") + b"\0" + files[relative])
    return total.hexdigest()


def verified_image_class_digest(image: str, *outputs: str) -> str:
    """The JVM-reported digest, after the source check, only if the image itself has exactly those bytes."""
    require_image_sources(*outputs)
    reported = image_class_digest(*outputs)
    if reported != image_tree_sha256(image):
        raise RuntimeError("the executed class tree differs from the classes of the cited image")
    return reported


def required_image(variable: str) -> str:
    """The exact image a drive runs. There is no default: a stale local tag must never stand in for the candidate's
    image (the gate exports the manifest's immutable references), so an unset or malformed variable stops the drive."""
    value = os.environ.get(variable, "")
    if not re.fullmatch(r"[A-Za-z0-9._/@:-]+", value):
        raise SystemExit(f"{variable} must name the exact image to run; there is no default")
    return value


def image_manifest_digest(image: str) -> str:
    inspected = subprocess.run(["docker", "image", "inspect", "--format", "{{.Descriptor.digest}}", image],
                               capture_output=True, text=True)
    digest = inspected.stdout.strip()
    if inspected.returncode or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        raise RuntimeError(f"the image {image} has no OCI descriptor digest")
    return digest


def bind_image(result: dict, image: str, *outputs: str) -> None:
    """Record in a drive result which image ran (its manifest digest) and which class tree it executed. The two
    belong together: the class digest is recomputed from this same image, and the manifest digest is what
    prepare_registry_manifest.py records for the broker, so a row can be checked against its manifest."""
    result["image_production_classes_sha256"] = verified_image_class_digest(image, *outputs)
    result["broker_image_manifest_digest"] = image_manifest_digest(image)
