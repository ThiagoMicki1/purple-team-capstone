FROM purple-team/offline-ids:v1-17914f353edfc958

COPY lab/protection/ids.py lab/protection/input_profiles.py /protection/

ENV PYTHONPATH=/runtime:/protection
ENTRYPOINT ["python", "-B", "/protection/ids.py"]
CMD ["serve-configured-profiles"]

LABEL org.purple-team.detector-profile="configured-input-profiles-v1" \
      org.purple-team.model-version="v1-17914f353edfc958"
