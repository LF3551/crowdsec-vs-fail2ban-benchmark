# Fail2ban from the upstream release tag, not a distribution package.
FROM python:3.13-slim
ARG F2B_VERSION=1.1.1
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates time procps >/dev/null \
 && pip install -q --no-cache-dir pyinotify setuptools \
 && curl -sL https://github.com/fail2ban/fail2ban/archive/refs/tags/${F2B_VERSION}.tar.gz | tar -xz -C /opt \
 && cd /opt/fail2ban-${F2B_VERSION} && python setup.py -q install \
 && mkdir -p /var/run/fail2ban /var/lib/fail2ban /logs
COPY jail.local /etc/fail2ban/jail.local
CMD ["fail2ban-server", "-xf", "--logtarget=STDOUT", "start"]
