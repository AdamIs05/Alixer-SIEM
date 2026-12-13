FROM node:20-alpine
WORKDIR /app
RUN chown node:node /app
COPY --chown=node:node package.json .
USER node
RUN npm install
COPY --chown=node:node . .
USER node
EXPOSE 5173
CMD ["npm", "run", "dev"]
