#!/bin/sh
# Start the Cuckoo 2.0.7 REST API. Analysis guests are not included.
set -eu

# The volume is owned by root. Cuckoo copies its data directory onto the
# working directory and then updates that directory's metadata, which the
# mount point rejects. Use a subdirectory this process creates and owns.
cwd="${CUCKOO_CWD:-/var/lib/cuckoo/cwd}"
export CUCKOO_CWD="$cwd"

case "$cwd" in
	/var/lib/cuckoo|/var/lib/cuckoo/*) ;;
	*)
		echo "CUCKOO_CWD must stay under /var/lib/cuckoo" >&2
		exit 1
		;;
esac

# A previous start can leave a directory with no .cwd marker. Cuckoo will
# not initialize that directory again, so remove it and start over.
if [ -d "$cwd" ] && [ ! -f "$cwd/.cwd" ]; then
	rm -rf "$cwd"
fi
mkdir -p "$cwd"

if [ ! -f "$cwd/conf/cuckoo.conf" ]; then
	cuckoo --cwd "$cwd" init
fi

if [ ! -f "$cwd/conf/cuckoo.conf" ]; then
	echo "cuckoo init did not write $cwd/conf/cuckoo.conf" >&2
	exit 1
fi

python - "$cwd/conf/cuckoo.conf" "${CUCKOO_API_TOKEN:-}" <<'PY'
import sys
path, token = sys.argv[1], sys.argv[2]
lines = open(path, "rb").read().splitlines()
found = False
out = []
for line in lines:
    if line.startswith("api_token"):
        out.append("api_token = %s" % token)
        found = True
    else:
        out.append(line)
if not found:
    sys.stderr.write("cuckoo.conf has no api_token setting\n")
    sys.exit(1)
open(path, "wb").write("\n".join(out) + "\n")
PY

exec cuckoo --cwd "$cwd" api --host 0.0.0.0 --port 8090
