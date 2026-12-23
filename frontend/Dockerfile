# Builds the React app and serves it with nginx (docs/architecture.md, service web).

FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.28-alpine
ENV SIEVE_WEB_HOSTS="localhost 127.0.0.1" SIEVE_FRONT_PAGE="/index.html"
COPY nginx.conf.template /etc/nginx/templates/default.conf.template
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
