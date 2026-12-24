FROM node:latest
WORKDIR /srv
COPY . .
RUN npm install
ENV JWT_SECRET=FAKEjwtSecretDoNotUse0000VibeScan1234
USER root
EXPOSE 3000
CMD ["node", "server.js"]
