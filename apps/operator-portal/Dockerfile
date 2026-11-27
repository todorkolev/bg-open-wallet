FROM docker.io/library/node@sha256:6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d
WORKDIR /app
COPY package.json ./
COPY src/*.ts src/session.js src/style.css ./src/
USER 1000:1000
EXPOSE 8080
CMD ["node", "src/server.ts"]
