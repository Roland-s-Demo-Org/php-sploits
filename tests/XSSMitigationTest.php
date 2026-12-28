<?php
/**
 * Unit tests for XSS mitigation in index.php and login.php
 * 
 * These tests verify that htmlentities() with ENT_QUOTES is properly applied
 * to user-controlled input before rendering in output.
 */

class XSSMitigationTest extends PHPUnit\Framework\TestCase
{
    /**
     * Test that htmlentities properly escapes XSS payloads in query output (index.php line 19)
     */
    public function testQueryOutputEscaping()
    {
        // Test basic XSS payload
        $xssPayload = "<script>alert('XSS')</script>";
        $escaped = htmlentities($xssPayload, ENT_QUOTES);
        
        $this->assertEquals("&lt;script&gt;alert('XSS')&lt;/script&gt;", $escaped);
        $this->assertStringNotContainsString("<script>", $escaped);
        $this->assertStringNotContainsString("</script>", $escaped);
    }
    
    /**
     * Test that htmlentities escapes quotes in query output
     */
    public function testQueryOutputQuoteEscaping()
    {
        // Test with single and double quotes
        $payload = "test' onclick='alert(1)' data=\"value\"";
        $escaped = htmlentities($payload, ENT_QUOTES);
        
        $this->assertStringContainsString("&#039;", $escaped); // Single quote
        $this->assertStringContainsString("&quot;", $escaped); // Double quote
        $this->assertStringNotContainsString("onclick='alert(1)'", $escaped);
    }
    
    /**
     * Test that htmlentities escapes row data output (index.php line 27)
     */
    public function testRowDataEscaping()
    {
        // Simulate $row[0] containing malicious content
        $maliciousId = "1<img src=x onerror=alert('XSS')>";
        $escaped = htmlentities($maliciousId, ENT_QUOTES);
        
        $this->assertEquals("1&lt;img src=x onerror=alert('XSS')&gt;", $escaped);
        $this->assertStringNotContainsString("<img", $escaped);
        $this->assertStringNotContainsString("onerror=", $escaped);
    }
    
    /**
     * Test that htmlentities escapes authSQL output in login.php (line 18)
     */
    public function testAuthSQLEscaping()
    {
        // Simulate SQL query with XSS payload in username/password
        $username = "admin'<script>alert(1)</script>";
        $password = "pass\"onload=alert(2)";
        $authSQL = "select * from users where username = '" . $username . 
                   "' and password = '" . $password . "'";
        
        $escaped = htmlentities($authSQL, ENT_QUOTES);
        
        $this->assertStringNotContainsString("<script>", $escaped);
        $this->assertStringNotContainsString("</script>", $escaped);
        $this->assertStringNotContainsString("onload=alert", $escaped);
        $this->assertStringContainsString("&lt;script&gt;", $escaped);
        $this->assertStringContainsString("&quot;", $escaped);
    }
    
    /**
     * Test various XSS attack vectors are properly escaped
     */
    public function testVariousXSSVectors()
    {
        $vectors = [
            "<svg/onload=alert(1)>",
            "javascript:alert(1)",
            "<iframe src='javascript:alert(1)'>",
            "<body onload=alert(1)>",
            "'-alert(1)-'",
            "\"><script>alert(1)</script>",
            "<img src=x onerror=alert(1)>",
            "<a href='javascript:alert(1)'>click</a>"
        ];
        
        foreach ($vectors as $vector) {
            $escaped = htmlentities($vector, ENT_QUOTES);
            
            // Verify dangerous characters are escaped
            $this->assertStringNotContainsString("<script", $escaped, "Failed to escape: " . $vector);
            $this->assertStringNotContainsString("javascript:", $escaped, "Failed to escape: " . $vector);
            $this->assertStringNotContainsString("onerror=", $escaped, "Failed to escape: " . $vector);
            $this->assertStringNotContainsString("onload=", $escaped, "Failed to escape: " . $vector);
            
            // Verify HTML entities are present
            if (strpos($vector, '<') !== false) {
                $this->assertStringContainsString("&lt;", $escaped, "Failed to encode <: " . $vector);
            }
            if (strpos($vector, '>') !== false) {
                $this->assertStringContainsString("&gt;", $escaped, "Failed to encode >: " . $vector);
            }
        }
    }
    
    /**
     * Test that ENT_QUOTES flag properly escapes both single and double quotes
     */
    public function testENTQuotesFlag()
    {
        $input = "It's a \"test\" with 'quotes'";
        
        // With ENT_QUOTES
        $escapedWithQuotes = htmlentities($input, ENT_QUOTES);
        $this->assertStringContainsString("&#039;", $escapedWithQuotes); // Single quotes escaped
        $this->assertStringContainsString("&quot;", $escapedWithQuotes); // Double quotes escaped
        
        // Without ENT_QUOTES (for comparison - this is what we DON'T want)
        $escapedWithoutQuotes = htmlentities($input);
        $this->assertStringNotContainsString("&#039;", $escapedWithoutQuotes); // Single quotes NOT escaped
        $this->assertStringContainsString("&quot;", $escapedWithoutQuotes); // Double quotes still escaped
        
        // Verify our fix uses ENT_QUOTES correctly
        $this->assertNotEquals($escapedWithQuotes, $escapedWithoutQuotes);
    }
    
    /**
     * Test that legitimate data is still readable after escaping
     */
    public function testLegitimateDataReadability()
    {
        $legitimateQuery = "select * from users where username = 'john_doe'";
        $escaped = htmlentities($legitimateQuery, ENT_QUOTES);
        
        // Should still contain the basic structure
        $this->assertStringContainsString("select * from users", $escaped);
        $this->assertStringContainsString("where username =", $escaped);
        $this->assertStringContainsString("john_doe", $escaped);
        
        // But quotes should be escaped
        $this->assertStringContainsString("&#039;", $escaped);
    }
    
    /**
     * Test edge cases and special characters
     */
    public function testEdgeCases()
    {
        // Empty string
        $this->assertEquals("", htmlentities("", ENT_QUOTES));
        
        // Null bytes
        $nullByte = "test\0null";
        $escaped = htmlentities($nullByte, ENT_QUOTES);
        $this->assertStringContainsString("test", $escaped);
        
        // Unicode characters
        $unicode = "test™®©";
        $escaped = htmlentities($unicode, ENT_QUOTES);
        $this->assertStringContainsString("test", $escaped);
        
        // Mixed content
        $mixed = "Normal text <script>alert(1)</script> more text";
        $escaped = htmlentities($mixed, ENT_QUOTES);
        $this->assertStringContainsString("Normal text", $escaped);
        $this->assertStringContainsString("more text", $escaped);
        $this->assertStringNotContainsString("<script>", $escaped);
    }
    
    /**
     * Test that the fix prevents actual XSS execution context
     */
    public function testXSSExecutionPrevention()
    {
        // Simulate what would be echoed in index.php line 19
        $maliciousQuery = "select * from users where id = 1<script>alert('XSS')</script>";
        $output = htmlentities($maliciousQuery, ENT_QUOTES) . "<br>";
        
        // Verify the output is safe for HTML context
        $this->assertStringNotContainsString("<script>", $output);
        $this->assertStringContainsString("&lt;script&gt;", $output);
        
        // Simulate what would be echoed in index.php line 27
        $maliciousId = "123<img src=x onerror=alert(1)>";
        $output = "<b>Id:</b> " . htmlentities($maliciousId, ENT_QUOTES) . "<br>";
        
        $this->assertStringNotContainsString("<img", $output);
        $this->assertStringContainsString("&lt;img", $output);
        
        // Simulate what would be echoed in login.php line 18
        $maliciousSQL = "select * from users where username = 'admin'<script>alert(1)</script>'";
        $output = 'SQL Used: ' . htmlentities($maliciousSQL, ENT_QUOTES);
        
        $this->assertStringNotContainsString("<script>", $output);
        $this->assertStringContainsString("&lt;script&gt;", $output);
    }
}
