# Dashboard image: FastAPI app + live pipeline (tcpdump, CICFlowMeter, kubectl).
# Built by .github/workflows/dashboard-image.yml and pushed to GitHub's registry (ghcr.io),
# so the machine that runs K3s never needs Docker. Build context: the repository root.

# --- CICFlowMeter (the same GintsEngelen fork scripts/setup_lab.sh builds) ---------------
FROM maven:3.9-eclipse-temurin-17 AS cicflowmeter
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 https://github.com/GintsEngelen/CICFlowMeter.git /root/CICFlowMeter
WORKDIR /root/CICFlowMeter
RUN mvn -q install:install-file -Dfile=jnetpcap/linux/jnetpcap-1.4.r1425/jnetpcap.jar \
        -DgroupId=org.jnetpcap -DartifactId=jnetpcap -Dversion=1.4.1 -Dpackaging=jar \
 && mvn -q -DskipTests package

# --- runtime ------------------------------------------------------------------------------
FROM python:3.13-slim-bookworm
ARG KUBECTL_VERSION=v1.31.4
RUN apt-get update \
 && apt-get install -y --no-install-recommends openjdk-17-jre-headless tcpdump libpcap-dev ca-certificates curl \
 && curl -fsSL -o /usr/local/bin/kubectl "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" \
 && chmod +x /usr/local/bin/kubectl \
 && apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/*
ENV HOME=/root PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY --from=cicflowmeter /root/CICFlowMeter/target/CICFlowMeterV3-0.0.4-SNAPSHOT.jar /root/CICFlowMeter/target/
COPY --from=cicflowmeter /root/CICFlowMeter/jnetpcap /root/CICFlowMeter/jnetpcap
COPY --from=cicflowmeter /root/.m2/repository/org/jnetpcap /root/.m2/repository/org/jnetpcap
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
RUN chmod +x deploy/dashboard/entrypoint.sh
ENTRYPOINT ["/app/deploy/dashboard/entrypoint.sh"]
