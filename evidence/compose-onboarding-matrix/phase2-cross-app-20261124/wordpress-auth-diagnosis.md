# WordPress temporary app-password diagnostic

During the isolated IDS check, the first benign `POST /wp-json/wp/v2/posts` returned HTTP 401 and no profile event reached the detector. No request body or credential was saved.

The pinned app image was inspected locally with:

```powershell
docker run --rm --pull=never --entrypoint php `
  purple-team/local/wordpress-catalog:phase5-sqli-json-profile-20261122 `
  -r '$p="/usr/src/wordpress/wp-includes/user.php"; $s=file_get_contents($p); $i=strpos($s,"function wp_is_application_passwords_supported"); echo substr($s,$i,260);'
```

The core implementation enables application passwords when TLS is active or `WP_ENVIRONMENT_TYPE` is `local`. The disposable profile is an internal HTTP lab, so the IDS overlay now sets `WP_ENVIRONMENT_TYPE=local`; the base app Compose input is unchanged. The following clean run returned HTTP 201 for the five benign draft controls, created four bounded scorer events, skipped the oversized body, and removed all five drafts. This setting is limited to the local isolated onboarding overlay.
