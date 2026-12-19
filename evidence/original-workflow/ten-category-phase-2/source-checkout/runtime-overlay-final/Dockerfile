FROM purple-team/juice-shop-phase2:dd274335bdd02faa1b88ab26ec6cd88eb23fb18e-base
ARG VCS_REF
LABEL org.opencontainers.image.revision=$VCS_REF
COPY fileServer.js /juice-shop/build/routes/fileServer.js
COPY fileServer.ts /juice-shop/routes/fileServer.ts
