FROM purple-team/juice-shop-phase3:eebf5f697b14502c00fa17b24972c28a4a94198c AS phase3
FROM node:22@sha256:e13726ca604184d7a91fcacab1fc09eefd642dc28e79ac34e85540dd93b78cfb
COPY --from=phase3 /juice-shop/node_modules /juice-shop/node_modules
COPY --from=phase3 /juice-shop/frontend/dist /juice-shop/frontend/dist
COPY . /juice-shop
WORKDIR /juice-shop
EXPOSE 3000
CMD ["node", "build/app.js"]