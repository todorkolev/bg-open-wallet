FROM docker.io/library/node@sha256:6f7b03f7c2c8e2e784dcf9295400527b9b1270fd37b7e9a7285cf83b6951452d

WORKDIR /opt/bgow/selfcare
COPY --chown=1000:1000 package.json ./
COPY --chown=1000:1000 src/ src/
USER 1000:1000
EXPOSE 8080
ENTRYPOINT ["node", "src/server.ts"]
