FROM node:22.23.5-alpine3.24@sha256:12f54cafa58d0e96554ae05871e29663ff7241836377dc9a7916449b8adb062c
RUN apk upgrade --no-cache
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY app.mjs health.test.mjs ./
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-v1.22.22 /root/.npm
CMD ["node", "app.mjs"]