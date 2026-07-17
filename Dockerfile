FROM node:22-alpine

WORKDIR /app

COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

COPY --chown=node:node public ./public
COPY --chown=node:node src ./src
RUN npm run check \
    && find ./public -type d -exec chmod 0755 {} + \
    && find ./public -type f -exec chmod 0644 {} +

ENV NODE_ENV=production
EXPOSE 8080

HEALTHCHECK --interval=20s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null || exit 1

USER node
CMD ["node", "src/server.js"]
