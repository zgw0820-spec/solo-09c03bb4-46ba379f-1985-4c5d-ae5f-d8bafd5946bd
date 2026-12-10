FROM node:22-alpine

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY public ./public

ENV NODE_ENV=production \
    HTTP_PORT=8080 \
    DNS_PORT=5353

EXPOSE 8080 5353/udp 5353/tcp

USER node
CMD ["node", "src/server/main.js"]
