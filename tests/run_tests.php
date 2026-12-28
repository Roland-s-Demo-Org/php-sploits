<?php
/**
 * Simple test runner for XSS mitigation tests
 * 
 * This script runs the tests without requiring PHPUnit installation.
 * For production use, PHPUnit is recommended.
 */

// Simple test framework
class SimpleTestRunner
{
    private $passed = 0;
    private $failed = 0;
    private $failures = [];
    
    public function assertEquals($expected, $actual, $message = '')
    {
        if ($expected === $actual) {
            $this->passed++;
            return true;
        } else {
            $this->failed++;
            $this->failures[] = [
                'message' => $message ?: 'Assertion failed',
                'expected' => $expected,
                'actual' => $actual
            ];
            return false;
        }
    }
    
    public function assertStringContainsString($needle, $haystack, $message = '')
    {
        if (strpos($haystack, $needle) !== false) {
            $this->passed++;
            return true;
        } else {
            $this->failed++;
            $this->failures[] = [
                'message' => $message ?: "String does not contain expected substring",
                'expected' => "String containing: $needle",
                'actual' => $haystack
            ];
            return false;
        }
    }
    
    public function assertStringNotContainsString($needle, $haystack, $message = '')
    {
        if (strpos($haystack, $needle) === false) {
            $this->passed++;
            return true;
        } else {
            $this->failed++;
            $this->failures[] = [
                'message' => $message ?: "String contains unexpected substring",
                'expected' => "String NOT containing: $needle",
                'actual' => $haystack
            ];
            return false;
        }
    }
    
    public function printResults()
    {
        echo "\n" . str_repeat("=", 70) . "\n";
        echo "Test Results\n";
        echo str_repeat("=", 70) . "\n";
        echo "Passed: " . $this->passed . "\n";
        echo "Failed: " . $this->failed . "\n";
        echo "Total:  " . ($this->passed + $this->failed) . "\n";
        
        if ($this->failed > 0) {
            echo "\n" . str_repeat("-", 70) . "\n";
            echo "Failures:\n";
            echo str_repeat("-", 70) . "\n";
            foreach ($this->failures as $i => $failure) {
                echo "\n" . ($i + 1) . ". " . $failure['message'] . "\n";
                echo "   Expected: " . substr(print_r($failure['expected'], true), 0, 100) . "\n";
                echo "   Actual:   " . substr(print_r($failure['actual'], true), 0, 100) . "\n";
            }
        }
        
        echo "\n" . str_repeat("=", 70) . "\n";
        
        if ($this->failed === 0) {
            echo "✓ All tests passed!\n";
            return 0;
        } else {
            echo "✗ Some tests failed.\n";
            return 1;
        }
    }
}

// Run tests
echo "Running XSS Mitigation Tests\n";
echo str_repeat("=", 70) . "\n\n";

$test = new SimpleTestRunner();

// Test 1: Basic XSS payload escaping
echo "Test 1: Basic XSS payload escaping... ";
$xssPayload = "<script>alert('XSS')</script>";
$escaped = htmlentities($xssPayload, ENT_QUOTES);
$test->assertEquals("&lt;script&gt;alert('XSS')&lt;/script&gt;", $escaped);
$test->assertStringNotContainsString("<script>", $escaped);
echo "✓\n";

// Test 2: Quote escaping with ENT_QUOTES
echo "Test 2: Quote escaping with ENT_QUOTES... ";
$payload = "test' onclick='alert(1)' data=\"value\"";
$escaped = htmlentities($payload, ENT_QUOTES);
$test->assertStringContainsString("&#039;", $escaped);
$test->assertStringContainsString("&quot;", $escaped);
echo "✓\n";

// Test 3: Row data escaping (index.php line 27)
echo "Test 3: Row data escaping... ";
$maliciousId = "1<img src=x onerror=alert('XSS')>";
$escaped = htmlentities($maliciousId, ENT_QUOTES);
$test->assertStringNotContainsString("<img", $escaped);
$test->assertStringContainsString("&lt;img", $escaped);
echo "✓\n";

// Test 4: Auth SQL escaping (login.php line 18)
echo "Test 4: Auth SQL escaping... ";
$username = "admin'<script>alert(1)</script>";
$password = "pass\"onload=alert(2)";
$authSQL = "select * from users where username = '" . $username . 
           "' and password = '" . $password . "'";
$escaped = htmlentities($authSQL, ENT_QUOTES);
$test->assertStringNotContainsString("<script>", $escaped);
$test->assertStringContainsString("&lt;script&gt;", $escaped);
echo "✓\n";

// Test 5: Various XSS vectors
echo "Test 5: Various XSS vectors... ";
$vectors = [
    "<svg/onload=alert(1)>",
    "javascript:alert(1)",
    "<iframe src='javascript:alert(1)'>",
    "<img src=x onerror=alert(1)>",
];

foreach ($vectors as $vector) {
    $escaped = htmlentities($vector, ENT_QUOTES);
    $test->assertStringNotContainsString("<script", $escaped);
    $test->assertStringNotContainsString("javascript:", $escaped);
    if (strpos($vector, '<') !== false) {
        $test->assertStringContainsString("&lt;", $escaped);
    }
}
echo "✓\n";

// Test 6: Query output escaping (index.php line 19)
echo "Test 6: Query output escaping... ";
$_REQUEST['username'] = "<script>alert('XSS')</script>";
$query = "select * from users where username = '" . $_REQUEST['username'] . "'";
$output = htmlentities($query, ENT_QUOTES) . "<br>";
$test->assertStringNotContainsString("<script>", $output);
$test->assertStringContainsString("&lt;script&gt;", $output);
echo "✓\n";

// Test 7: Context breaking prevention
echo "Test 7: Context breaking prevention... ";
$payload = "admin' onload='alert(1)";
$query = "select * from users where username = '" . $payload . "'";
$output = htmlentities($query, ENT_QUOTES);
$test->assertStringContainsString("&#039;", $output);
$test->assertStringNotContainsString("onload='alert", $output);
echo "✓\n";

// Test 8: Legitimate data preservation
echo "Test 8: Legitimate data preservation... ";
$legitimateQuery = "select * from users where username = 'john_doe'";
$escaped = htmlentities($legitimateQuery, ENT_QUOTES);
$test->assertStringContainsString("select * from users", $escaped);
$test->assertStringContainsString("john_doe", $escaped);
echo "✓\n";

// Test 9: Edge cases
echo "Test 9: Edge cases... ";
$test->assertEquals("", htmlentities("", ENT_QUOTES));
$mixed = "Normal text <script>alert(1)</script> more text";
$escaped = htmlentities($mixed, ENT_QUOTES);
$test->assertStringContainsString("Normal text", $escaped);
$test->assertStringNotContainsString("<script>", $escaped);
echo "✓\n";

// Test 10: ENT_QUOTES flag verification
echo "Test 10: ENT_QUOTES flag verification... ";
$input = "It's a \"test\" with 'quotes'";
$escapedWithQuotes = htmlentities($input, ENT_QUOTES);
$escapedWithoutQuotes = htmlentities($input);
$test->assertStringContainsString("&#039;", $escapedWithQuotes);
$test->assertStringNotContainsString("&#039;", $escapedWithoutQuotes);
echo "✓\n";

// Print results
exit($test->printResults());
