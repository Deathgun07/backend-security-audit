FROM node:22-alpine AS build
WORKDIR /app
COPY package.json ./
RUN npm ci
FROM node:22-alpine
WORKDIR /app
COPY --from=build /app /app
USER node
CMD ["node", "server.js"]
