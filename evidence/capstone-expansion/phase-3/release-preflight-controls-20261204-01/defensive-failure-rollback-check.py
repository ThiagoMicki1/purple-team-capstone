import json, sys, tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0, str(Path.cwd() / "templates" / "secure-ci" / "ci"))
import secure_release
with tempfile.TemporaryDirectory() as temporary:
    root=Path(temporary)
    (root/"ci").mkdir()
    policy_path=root/"ci"/"security-policy.json"
    policy_path.write_text('{"schema_version":"secure-ci-policy/v1"}\n', encoding="utf-8")
    release_dir=root/"release"
    release_dir.mkdir()
    archive=release_dir/"candidate.oci.tar"
    archive.write_bytes(b"fixture OCI archive")
    manifest="sha256:"+"a"*64
    release={"schema_version":"secure-ci-release/v1","decision":"eligible",
             "repository_id":"local:fixture","source_revision":"fixture-revision",
             "policy_sha256":secure_release.sha256_file(policy_path),
             "image":{"reference":"fixture:release","manifest_digest":manifest,
                      "archive_sha256":secure_release.sha256_file(archive)}}
    release["release_digest"]=secure_release.canonical_digest(release)
    approval={"schema_version":"secure-ci-promotion-approval/v1","decision":"approve",
              "approved_by":"isolated test fixture","approved_at_utc":"2026-12-04T00:00:00Z",
              "repository_id":release["repository_id"],"source_revision":release["source_revision"],
              "release_digest":release["release_digest"],"image_manifest_digest":manifest,"simulation":False}
    record_path=release_dir/"release-record.json"
    approval_path=root/"approval.json"
    secure_release.write_json(record_path,release)
    secure_release.write_json(approval_path,approval)
    calls=[]
    def command(argv,**kwargs):
        calls.append(argv)
        if argv[:2]==["docker","load"]: stdout=""
        elif argv[:3]==["docker","image","inspect"]: stdout=manifest
        elif argv[:3]==["docker","container","inspect"]: stdout=manifest
        elif argv[-3:]==["ps","-q","app"]: stdout="fixture-container"
        elif argv[-2:]==["ps","-q"]: stdout=""
        elif "run" in argv: return secure_release.subprocess.CompletedProcess(argv,1,"","intentional defensive test failure")
        elif "up" in argv or "config" in argv or "exec" in argv or "down" in argv: stdout=""
        else: raise AssertionError(f"unexpected command: {argv}")
        return secure_release.subprocess.CompletedProcess(argv,0,stdout,"")
    output=root/"staging"
    with patch.object(secure_release,"ROOT",root), \
         patch.object(secure_release,"archive_identity",return_value={"manifest_digest":manifest}), \
         patch.object(secure_release,"read_policy",return_value={"test_file":"health.test.cjs"}), \
         patch.object(secure_release,"command",side_effect=command):
        try:
            secure_release.stage(record_path,approval_path,output)
        except RuntimeError as error:
            assert str(error)=="staging verification failed", str(error)
        else:
            raise AssertionError("failed defensive test was accepted")
    assert any("run" in argv and "defensive" in argv for argv in calls)
    assert any("down" in argv for argv in calls)
    assert any(argv[-2:]==["ps","-q"] for argv in calls)
    assert not (output/"staging-record.json").exists()
    result={"schema_version":"capstone-stage-negative-control/v1","case":"failed_defensive_test","result":"PASS hold and teardown","stage_error":"staging verification failed","defensive_command_exit_code":1,"cleanup_down_called":True,"remaining_project_containers":0,"staging_record_written":False,"fixture":"temporary fake OCI and mocked Docker commands; no container started","commands":["docker load","image inspect","compose config","compose ps","compose up","container inspect","health exec","defensive run (exit 1)","compose down","compose ps (empty)"]}
    (Path(__file__).parent/"defensive-failure-rollback-check.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8")
    print(json.dumps(result,sort_keys=True))
