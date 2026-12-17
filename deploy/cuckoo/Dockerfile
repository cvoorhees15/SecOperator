FROM ubuntu:18.04

ENV DEBIAN_FRONTEND=noninteractive \
	CUCKOO_CWD=/var/lib/cuckoo/cwd \
	LANG=C.UTF-8 \
	PYTHONDONTWRITEBYTECODE=1 \
	PYTHONUNBUFFERED=1 \
	PIP_DISABLE_PIP_VERSION_CHECK=1

# Cuckoo 2.0.7 is Python 2.7 only. Ubuntu 18.04 is the last Ubuntu release
# that still ships it. This image serves the REST API and does not include
# an analysis guest.
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		python \
		python-pip \
		python-dev \
		python-setuptools \
		build-essential \
		libjpeg-dev \
		zlib1g-dev \
		libssl-dev \
		libffi-dev \
		libxml2-dev \
		libxslt1-dev \
		libmagic1 \
		libmagic-dev \
		libjansson-dev \
		pkg-config \
		ca-certificates \
	&& rm -rf /var/lib/apt/lists/*

# pip 20.3.4 is the last release that supports Python 2.7.
# setuptools 45 and wheel 0.38 dropped it.
RUN python -m pip install --no-cache-dir \
		'pip==20.3.4' \
		'setuptools==44.1.1' \
		'wheel==0.37.1' \
	&& MAKEFLAGS='-j2' python -m pip install --no-cache-dir 'cuckoo==2.0.7' \
	&& useradd --uid 1000 --create-home --shell /usr/sbin/nologin cuckoo \
	&& mkdir -p /var/lib/cuckoo \
	&& chown cuckoo:cuckoo /var/lib/cuckoo

# Flask 0.12.2 calls request.is_xhr. Werkzeug 1.0 removed that attribute,
# and pip selects 1.0.1 because Flask does not cap the version. 0.16.1 is
# the last release that still provides it.
RUN python -m pip install --no-cache-dir 'Werkzeug==0.16.1'

# roach 0.1.2 ships an x86_64 aPLib library and loads it while Cuckoo is
# imported. On arm64 that load raises OSError, which the package does not
# catch, so the API process never starts. aPLib is used to unpack samples
# during processing. This image has no analysis guest, so leave it unloaded.
RUN python - <<'PY'
import io
import os
path = "/usr/local/lib/python2.7/dist-packages/roach/native/aplib.py"
text = io.open(path, "r", encoding="utf-8").read()
old = "except ImportError as e:\n    aplib = None\n"
new = "except (ImportError, OSError):\n    aplib = None\n"
if old not in text:
    raise SystemExit("roach aplib loader did not match the expected source")
io.open(path, "w", encoding="utf-8").write(text.replace(old, new, 1))
pyc = path + "c"
if os.path.exists(pyc):
    os.remove(pyc)
PY

COPY entrypoint.sh /usr/local/bin/cuckoo-entrypoint
RUN chmod 755 /usr/local/bin/cuckoo-entrypoint

USER cuckoo
WORKDIR /var/lib/cuckoo
EXPOSE 8090
ENTRYPOINT ["cuckoo-entrypoint"]
