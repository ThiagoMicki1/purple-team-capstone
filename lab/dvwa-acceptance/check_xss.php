<?php
declare(strict_types=1);

// Run the renderer directly with punctuation that cannot form a markup tag.
function inspectOutput(callable $render): int
{
    $escapeCount = 0;
    foreach (['Lime < Pear & Plum > Date "Fresh"', "Café & 'Tea'"] as $text) {
        $output = $render($text);
        $escaped = htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        if ($output === '<pre>Hello ' . $escaped . '</pre>') {
            ++$escapeCount;
        } elseif ($output !== '<pre>Hello ' . $text . '</pre>') {
            throw new RuntimeException('The renderer did not return the expected greeting.');
        }
    }
    return $escapeCount;
}

$positiveControl = inspectOutput(static fn(string $text): string =>
    '<pre>Hello ' . htmlspecialchars($text, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</pre>');
if ($positiveControl !== 2) {
    throw new RuntimeException('The encoding positive control failed.');
}

$escaped = inspectOutput(static function (string $text): string {
    $_GET = ['name' => $text];
    $html = '';
    ob_start();
    require '/var/www/html/vulnerabilities/xss_r/source/low.php';
    if (trim(ob_get_clean()) !== '') {
        throw new RuntimeException('Unexpected output outside the greeting.');
    }
    return $html;
});

echo json_encode([
    'assertion_passed' => $escaped === 2,
    'ordinary_text_cases' => 2,
    'escaped_text_cases' => $escaped,
    'positive_control_passed' => $positiveControl === 2,
], JSON_THROW_ON_ERROR), PHP_EOL;
