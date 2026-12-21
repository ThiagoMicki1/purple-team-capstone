FROM docker.io/library/python@sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177
COPY requirements-detector.lock /tmp/requirements-detector.lock
RUN python -m pip install --disable-pip-version-check --no-cache-dir -r /tmp/requirements-detector.lock
COPY lab/protection/ids.py lab/protection/runtime.py lab/protection/gate.py lab/protection/demo.py lab/protection/ddos_flow.py lab/protection/input_profiles.py /protection/
COPY scripts/offline_detector.py /runtime/offline_detector.py
COPY evidence/phase-3/frozen.json /frozen.json
COPY evidence/phase-3/default/shared/ /bundle/
ENV PYTHONPATH=/runtime
ENTRYPOINT ["python", "-B", "/protection/ids.py"]
CMD ["serve"]
