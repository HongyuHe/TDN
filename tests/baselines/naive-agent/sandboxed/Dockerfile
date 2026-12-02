FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends bash coreutils findutils ripgrep jq sqlite3 python3 python3-numpy python3-pandas python3-networkx python3-fitz python3-pil python3-z3 poppler-utils tesseract-ocr procps time && rm -rf /var/lib/apt/lists/*
RUN useradd --uid 10001 --create-home auditor
ENV HOME=/work
WORKDIR /work
USER 10001:10001
CMD ["sleep", "infinity"]
