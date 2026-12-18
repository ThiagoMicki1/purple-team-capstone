<?php
declare(strict_types=1);

// Run PHP with -n so the real MySQLi extension stays unloaded.
function mysqli_query(object $connection, string $statement): bool
{
    $connection->direct[] = $statement;
    return true;
}

function mysqli_prepare(object $connection, string $statement): object
{
    $prepared = (object) ['statement' => $statement, 'types' => '', 'value' => null, 'executed' => []];
    $connection->prepared[] = $prepared;
    return $prepared;
}

function mysqli_stmt_bind_param(object $statement, string $types, mixed &$value): bool
{
    $statement->types = $types;
    $statement->value =& $value;
    return true;
}

function mysqli_stmt_execute(object $statement): bool
{
    $statement->executed[] = [$statement->types, $statement->value];
    return true;
}

function mysqli_stmt_get_result(object $statement): bool
{
    return true;
}

function mysqli_fetch_assoc(bool $result): ?array
{
    return null;
}

function mysqli_stmt_close(object $statement): bool
{
    return true;
}

function mysqli_close(object $connection): bool
{
    return true;
}

function observeLookup(callable $lookup, int $id): object
{
    $_REQUEST = ['Submit' => 'Submit', 'id' => (string) $id];
    $connection = (object) ['direct' => [], 'prepared' => []];
    $GLOBALS['___mysqli_ston'] = $connection;
    $lookup();
    return $connection;
}

function checkBinding(callable $lookup): array
{
    $first = observeLookup($lookup, 101);
    $second = observeLookup($lookup, 202);
    if (count($first->direct) === 1 && count($second->direct) === 1 &&
        $first->prepared === [] && $second->prepared === [] &&
        str_contains($first->direct[0], '101') && str_contains($second->direct[0], '202') &&
        $first->direct[0] !== $second->direct[0]) {
        return [false, 'direct_query', true, 0];
    }

    if ($first->direct === [] && $second->direct === [] &&
        count($first->prepared) === 1 && count($second->prepared) === 1) {
        [$a] = $first->prepared;
        [$b] = $second->prepared;
        if ($a->statement === $b->statement && substr_count($a->statement, '?') === 1 &&
            $a->executed === [['i', 101]] && $b->executed === [['i', 202]]) {
            return [true, 'prepared_statement', false, 1];
        }
    }

    throw new RuntimeException('Unexpected MySQLi call pattern. Review the check before interpreting the result.');
}

[$positiveControl] = checkBinding(static function (): void {
    $id = (int) $_REQUEST['id'];
    $statement = mysqli_prepare($GLOBALS['___mysqli_ston'], 'SELECT ?');
    mysqli_stmt_bind_param($statement, 'i', $id);
    mysqli_stmt_execute($statement);
});
if (!$positiveControl) {
    throw new RuntimeException('The prepared-statement positive control failed.');
}

// shortcut: this check covers the pinned DVWA procedural MySQLi handler, add separate contracts for other handlers or drivers.
define('MYSQL', 'mysql');
define('SQLITE', 'sqlite');
[$passed, $path, $varied, $parameters] = checkBinding(static function (): void {
    $_DVWA = ['SQLI_DB' => MYSQL];
    $html = '';
    require '/var/www/html/vulnerabilities/sqli/source/low.php';
});

echo json_encode([
    'assertion_passed' => $passed,
    'ordinary_lookups' => 2,
    'database_api_path' => $path,
    'statement_text_varied' => $varied,
    'separately_bound_parameters_per_lookup' => $parameters,
    'positive_control_passed' => $positiveControl,
], JSON_THROW_ON_ERROR), PHP_EOL;
exit($passed ? 0 : 1);
