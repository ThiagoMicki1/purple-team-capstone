<?php
$purple_sqli_receipt = null;

add_action('rest_after_insert_post', function ($post, $request, $creating) {
    global $purple_sqli_receipt;
    if (!$creating || $request->get_route() !== '/wp/v2/posts') {
        return;
    }
    $uri = (string) ($_SERVER['REQUEST_URI'] ?? '');
    if (parse_url($uri, PHP_URL_PATH) !== '/wp-json/wp/v2/posts') {
        return;
    }
    $params = $request->get_json_params();
    $present = is_array($params) && array_key_exists('title', $params);
    $value = $present && is_string($params['title']) ? $params['title'] : null;
    if ($present && !is_string($value)) {
        return;
    }
    $event = [
        'app_id' => 'wordpress-catalog',
        'environment' => 'isolated-staging',
        'profile' => 'wordpress.posts.title.v1',
        'method' => 'POST',
        'target' => $uri,
        'body' => $request->get_body(),
        'value_present' => $present,
        'value' => $value,
        'source_revision' => getenv('PURPLE_APP_SOURCE_REVISION') ?: '',
        'correlation_id' => wp_generate_uuid4(),
    ];
    $body = wp_json_encode($event, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if (!is_string($body)) {
        return;
    }
    $result = wp_remote_post('http://sqli-scorer:9000/score-json', [
        'headers' => [
            'Content-Type' => 'application/json',
            'X-Purple-Signature' => hash_hmac('sha256', $body, getenv('PURPLE_TEST_SECRET') ?: ''),
        ],
        'body' => $body,
        'timeout' => 2,
    ]);
    if (!is_wp_error($result) && wp_remote_retrieve_response_code($result) === 204) {
        $purple_sqli_receipt = $event['correlation_id'];
    }
}, 10, 3);

add_filter('rest_post_dispatch', function ($response) {
    global $purple_sqli_receipt;
    if (is_string($purple_sqli_receipt)) {
        $response->header('X-Purple-IDS-Receipt', $purple_sqli_receipt);
    }
    return $response;
}, 10, 1);
