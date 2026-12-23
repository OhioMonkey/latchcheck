FROM node:24-slim
RUN apt-get update && apt-get install -y --no-install-recommends chromium && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts
COPY bin bin
COPY src src
COPY public public
ENV LATCHCHECK_PUBLIC=1 LATCHCHECK_BROWSER=/usr/bin/chromium
USER node
EXPOSE 4173
CMD ["node", "bin/latchcheck.js", "serve"]
