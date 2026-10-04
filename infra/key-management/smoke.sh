#!/usr/bin/env bash
# One exact-candidate live drive. Registry closure remains fail-closed until
# every task-owned causal provider receipt exists for this same candidate.
set -euo pipefail

if (( $# != 2 )); then
  echo 'usage: smoke.sh EVIDENCE_DIRECTORY CANDIDATE_SHA' >&2
  exit 2
fi
evidence=$1
candidate=$2
source_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
repository=$(cd -- "$source_dir/../.." && pwd)
if [[ $evidence != /* || ! $candidate =~ ^[0-9a-f]{40}$ ]]; then
  echo 'absolute evidence directory and exact commit SHA required' >&2
  exit 2
fi
if [[ $(git -C "$repository" rev-parse HEAD) != "$candidate" ||
      $(git -C "$repository" rev-parse HEAD^) != $(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import registry_smoke; print(registry_smoke.BASE)' "$source_dir") ||
      -n $(git -C "$repository" status --porcelain --untracked-files=all) ]]; then
  echo 'smoke requires one clean candidate directly after the pinned parent (registry_smoke.BASE)' >&2
  exit 1
fi

# The classes are compiled from `git archive` of this exact candidate outside the checkout (a build
# directory inside it would make the candidate dirty); the builder records the candidate it used.
classes=${BGOW_OPS_KEYS_CLASSES:-$source_dir/build/classes}
if [[ $classes != /* || ! -f $classes/candidate.sha || $(< "$classes/candidate.sha") != "$candidate" ]]; then
  echo 'exact candidate classes (BGOW_OPS_KEYS_CLASSES with candidate.sha) are required' >&2
  exit 1
fi

if [[ ! -e $evidence/manifest.json ]]; then
  if [[ ${BGOW_SUPERSEDED_REGISTRY:-} != /* ]]; then
    echo 'BGOW_SUPERSEDED_REGISTRY (absolute directory of the accepted superseded registry receipts) is required' >&2
    exit 1
  fi
  python3 "$source_dir/prepare_registry_manifest.py" --evidence "$evidence" --candidate "$candidate" \
    --supersedes "$BGOW_SUPERSEDED_REGISTRY"
fi

mapfile -t image_refs < <(python3 - "$evidence/manifest.json" "$candidate" <<'PY'
import json, re, sys
manifest = json.load(open(sys.argv[1]))
if manifest.get('candidate') != sys.argv[2]:
    raise SystemExit('smoke image manifest is not candidate-bound')
for key in ('broker', 'spire', 'seal_init', 'openbao', 'edge'):
    image = manifest.get('images', {}).get(key, {})
    ref = image.get('immutable_reference', '')
    if (not re.fullmatch(r'[A-Za-z0-9._/-]+@sha256:[0-9a-f]{64}', ref) or
            ref.rsplit('@', 1)[1] != image.get('manifest_digest')):
        raise SystemExit('smoke immutable image reference or descriptor digest is missing: ' + key)
    print(ref)
PY
)
if (( ${#image_refs[@]} != 5 )); then
  echo 'smoke lacks exact broker/SPIRE/seal/OpenBao/edge images' >&2
  exit 1
fi
export BGOW_BROKER_IMAGE=${image_refs[0]}
export BGOW_SPIRE_IMAGE=${image_refs[1]}
export BGOW_SEAL_INIT_IMAGE=${image_refs[2]}
export BGOW_OPENBAO_IMAGE=${image_refs[3]}
export BGOW_EDGE_IMAGE=${image_refs[4]}

mkdir -p -- "$evidence/drive"
run_control() {
  local name=$1
  shift
  local result=0
  "$@" > "$evidence/drive/$name.stdout.log" 2> "$evidence/drive/$name.stderr.log" || result=$?
  printf '%s\n' "$result" > "$evidence/drive/$name.exit"
  if (( result != 0 )); then
    echo "live control failed: $name (exit $result)" >&2
    return 1
  fi
}

# Every focus creates a fresh run and proves its own token/secret teardown.
for focus in core extended openbao openbao_route witness_partition client_closure typed_ops agreement partition_escape envelope full_selected; do
  run_control "runtime-$focus" python3 "$source_dir/runtime_smoke.py" \
    --focus "$focus" --evidence "$evidence/drive/runtime-$focus.json"
done
# The seventeen pre-run certificates (op 29) on every issuing broker, then the independent oracle over them.
run_control runtime-run_certificates python3 "$source_dir/runtime_smoke.py" --focus run_certificates \
  --classes "$classes" --evidence "$evidence/drive/runtime-run_certificates.json"
run_control seal-pin python3 "$source_dir/seal_pin_smoke.py" --evidence "$evidence/drive/seal-pin.json"
run_control wrong-seal-pin python3 "$source_dir/seal_wrong_pin_smoke.py" \
  --evidence "$evidence/drive/wrong-seal-pin.json"
run_control edge-tls python3 "$source_dir/edge_tls_smoke.py" --evidence "$evidence/drive/edge-tls.json"
run_control profile-refusal python3 "$source_dir/profile_refusal_smoke.py" \
  --evidence "$evidence/drive/profile-refusal.json"
for class_dir in main raw-java test; do
  if [[ ! -d $classes/$class_dir ]]; then
    echo "exact candidate classes are missing: $class_dir" >&2
    exit 1
  fi
done
mkdir -p -- "$evidence/drive/envelope-token" "$evidence/drive/envelope-restart" "$evidence/drive/key-uniqueness"
run_control envelope-token python3 "$source_dir/envelope_token_smoke.py" \
  --classes "$classes" --evidence "$evidence/drive/envelope-token"
run_control envelope-restart python3 "$source_dir/envelope_token_smoke.py" \
  --classes "$classes" --evidence "$evidence/drive/envelope-restart" --restart
run_control key-uniqueness python3 "$source_dir/key_uniqueness_smoke.py" \
  --classes "$classes" --evidence "$evidence/drive/key-uniqueness"
# Key lifetimes (record, ephemeral, AEAD-30, MAC-30): expiry, autonomous destruction, restart and replacement, one fresh token per mode.
mkdir -p -- "$evidence/drive/lifecycle-token"
run_control lifecycle-token python3 "$source_dir/lifecycle_token_smoke.py" \
  --classes "$classes" --evidence "$evidence/drive/lifecycle-token"
# Seven NON_LIVE_CONTRACT_ONLY positive/refusal/restart controls over real SoftHSM tokens and the
# exact image's classes. They are capability proof only, never a live provider or producer result.
mkdir -p -- "$evidence/drive/temporal-contract.d"
run_control temporal-contract python3 "$source_dir/temporal_contract_smoke.py" \
  --classes "$classes" --evidence "$evidence/drive/temporal-contract.d" \
  --candidate "$candidate" --result "$evidence/drive/temporal-contract.json"

# Focused probes are inputs, never automatic full-registry PASS. A missing,
# partial, wrongly reasoned or wrong-owner row makes this command fail.
python3 "$source_dir/emit_registry.py" --evidence "$evidence" --candidate "$candidate"
python3 "$source_dir/registry_smoke.py" --evidence "$evidence" --candidate "$candidate"
