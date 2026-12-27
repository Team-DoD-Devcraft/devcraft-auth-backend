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
    && chown -R node:node /app /var/lib/devcraft-auth
COPY --from=build /app/dist ./dist

USER node
EXPOSE 5006
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('https://127.0.0.1:' + (process.env.PORT || 5006) + '/api/auth/ready', { rejectUnauthorized: false }).then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"
CMD ["node", "dist/server.js"]
