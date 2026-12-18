FROM purple-team/offline-ids:v1-17914f353edfc958

COPY lab/protection/ids.py lab/protection/sqli_router_runtime.py /protection/
COPY evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/step2-profile-router-freeze-v2.json evidence/original-workflow/ten-category-phase-5/phase5-sqli-controlled-benchmark-20261122/freeze_profile_router_v2.py /router/
COPY evidence/original-workflow/ten-category-phase-5/phase5-sqli-accepted-gate-proof-20261122/candidate-package-v1/contract.json /bundle-b/contract.json
COPY evidence/original-workflow/ten-category-phase-5/phase5-sqli-accepted-gate-proof-20261122/candidate-package-v1/model.joblib /bundle-b/model.joblib
COPY evidence/original-workflow/ten-category-phase-5/phase5-sqli-accepted-gate-proof-20261122/candidate-package-v1/vectorizer.joblib /bundle-b/vectorizer.joblib

LABEL org.purple-team.detector-profile="sqli-frozen-router-v2" \
      org.purple-team.sqli-router-sha256="96153eb4570091d8ca8de05e0c721dc35770ecdd91ecafd6e16f9e2d895beac5"

ENTRYPOINT ["python", "-B", "/protection/ids.py"]
CMD ["serve-sqli-router-lab"]
