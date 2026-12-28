<?php
/**
 * Bootstrap file for PHPUnit tests
 * 
 * This file is loaded before running tests to set up the test environment.
 */

// Set error reporting
error_reporting(E_ALL);
ini_set('display_errors', '1');

// Define test mode
define('TEST_MODE', true);

// Mock database functions if they don't exist
if (!function_exists('getSelect')) {
    function getSelect($query) {
        // Mock implementation for testing
        // Returns false to simulate no results
        return false;
    }
}

if (!function_exists('insertQuery')) {
    function insertQuery($query, $update = false) {
        // Mock implementation for testing
        return true;
    }
}

// Mock session if not started
if (session_status() === PHP_SESSION_NONE) {
    // Don't actually start session in tests, just ensure $_SESSION exists
    if (!isset($_SESSION)) {
        $_SESSION = [];
    }
}

// Ensure superglobals are initialized
if (!isset($_REQUEST)) {
    $_REQUEST = [];
}
if (!isset($_GET)) {
    $_GET = [];
}
if (!isset($_POST)) {
    $_POST = [];
}
if (!isset($_SERVER)) {
    $_SERVER = [];
}

echo "Test environment initialized.\n";
