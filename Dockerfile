FROM node:24-alpine AS build
WORKDIR /app

COPY package*.json ./
RUN npm ci
COPY tsconfig.json ./*.ts ./
RUN npm run build

FROM node:24-alpine AS runtime
WORKDIR /app
ENV NODE_ENV=production

COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force \
    && mkdir -p /var/lib/devcraft-auth/mentor-cvs \
    && chmod 0700 /var/lib/devcraft-auth/mentor-cvs \
    && chown -R node:node /app /var/lib/devcraft-auth
COPY --from=build /app/dist ./dist
COPY healthcheck.mjs ./healthcheck.mjs

USER node
EXPOSE 5006
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=5 \
  CMD ["node", "healthcheck.mjs"]
CMD ["node", "dist/server.js"]
