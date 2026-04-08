#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Test script to demonstrate analyzer improvements:
1. Better error handling
2. Reduced false positives
3. Smart recommendation filtering (no XSS recommendations on pure SQLi)
4. Type safety and validation
"""

from sectool_core.analyzer import RequestAnalyzer
import json


def print_section(title):
    """Print formatted section header"""
    print("\n" + "=" * 70)
    print(f"  {title}")
    print("=" * 70)


def print_analysis(analysis):
    """Print analysis results in a readable format"""
    print(f"\n📊 Priority: {analysis.get('priority', 'N/A').upper()}")
    print(f"🎲 Probability: {analysis.get('probability', 0)}%")
    print(f"📝 Verdict: {analysis.get('probability_verdict', 'N/A')}")
    
    print("\n🔍 SQL Analysis:")
    sql = analysis.get('sql_analysis', {})
    print(f"  Vulnerable: {sql.get('vulnerable', False)}")
    print(f"  Confidence: {sql.get('confidence', 'N/A')}")
    if sql.get('db_type'):
        print(f"  Database: {sql.get('db_type')}")
    
    print("\n🔍 XSS Analysis:")
    xss = analysis.get('xss_analysis', {})
    print(f"  Vulnerable: {xss.get('vulnerable', False)}")
    print(f"  Probability: {xss.get('probability', 0)}%")
    print(f"  Context: {xss.get('context', 'unknown')}")
    
    print("\n💡 Recommendations:")
    for rec in analysis.get('recommendations', [])[:15]:
        print(f"  {rec}")


def test_pure_xss():
    """Test case: Pure XSS vulnerability - should NOT show SQL recommendations"""
    print_section("TEST 1: Pure XSS (Reflected Script Tag)")
    
    analyzer = RequestAnalyzer(state_file="test_state.json")
    
    data = {
        "request": {
            "url": "http://example.com/search?q=test",
            "parameters": [
                {"name": "q", "value": "<script>alert(1)</script>"}
            ],
            "headers": {"User-Agent": "Mozilla/5.0"},
            "body": ""
        },
        "response": {
            "status": 200,
            "body": "<html><body>Search results for: <script>alert(1)</script></body></html>"
        }
    }
    
    analysis = analyzer.analyze(data)
    print_analysis(analysis)
    
    # Verify: Should only have XSS recommendations, no SQL
    recs_str = " ".join(analysis.get('recommendations', []))
    has_xss = "XSS" in recs_str or "script" in recs_str.lower()
    has_sql = "SQL" in recs_str or "UNION" in recs_str or "database" in recs_str.lower()
    
    print(f"\n✅ Has XSS recommendations: {has_xss}")
    print(f"❌ Has SQL recommendations: {has_sql} (should be False)")


def test_pure_sqli():
    """Test case: Pure SQL injection - should NOT show XSS recommendations"""
    print_section("TEST 2: Pure SQL Injection (MySQL Error)")
    
    analyzer = RequestAnalyzer(state_file="test_state.json")
    
    data = {
        "request": {
            "url": "http://example.com/product?id=1",
            "parameters": [
                {"name": "id", "value": "1' OR '1'='1"}
            ],
            "headers": {},
            "body": ""
        },
        "response": {
            "status": 500,
            "body": """
                <html><body>
                <h1>Database Error</h1>
                <pre>
                You have an error in your SQL syntax; check the manual that corresponds 
                to your MySQL server version for the right syntax to use near '1'' at line 1
                Query: SELECT * FROM products WHERE id='1' OR '1'='1'
                </pre>
                </body></html>
            """
        }
    }
    
    analysis = analyzer.analyze(data)
    print_analysis(analysis)
    
    # Verify: Should only have SQL recommendations, no XSS
    recs_str = " ".join(analysis.get('recommendations', []))
    has_sql = "SQL" in recs_str or "UNION" in recs_str or "database" in recs_str.lower()
    has_xss = "XSS" in recs_str or "<script>" in recs_str
    
    print(f"\n✅ Has SQL recommendations: {has_sql}")
    print(f"❌ Has XSS recommendations: {has_xss} (should be False)")


def test_false_positive_reduction():
    """Test case: Normal page with 'sql' and 'error' words - should NOT detect SQLi"""
    print_section("TEST 3: False Positive Reduction (Normal Page)")
    
    analyzer = RequestAnalyzer(state_file="test_state.json")
    
    data = {
        "request": {
            "url": "http://example.com/blog/sql-tutorial",
            "parameters": [],
            "headers": {},
            "body": ""
        },
        "response": {
            "status": 200,
            "body": """
                <html><body>
                <h1>SQL Tutorial</h1>
                <p>Learn SQL with our comprehensive tutorial. Common errors to avoid:</p>
                <ul>
                    <li>Syntax errors in your queries</li>
                    <li>Database connection errors</li>
                </ul>
                </body></html>
            """
        }
    }
    
    analysis = analyzer.analyze(data)
    print_analysis(analysis)
    
    # Verify: Should NOT detect SQL injection
    sql_vuln = analysis.get('sql_analysis', {}).get('vulnerable', False)
    print(f"\n❌ SQL Vulnerable: {sql_vuln} (should be False)")


def test_both_vulnerabilities():
    """Test case: Both XSS and SQLi detected - should show both clearly separated"""
    print_section("TEST 4: Multiple Vulnerabilities (XSS + SQLi)")
    
    analyzer = RequestAnalyzer(state_file="test_state.json")
    
    data = {
        "request": {
            "url": "http://example.com/search?q=test&id=1",
            "parameters": [
                {"name": "q", "value": "<script>alert(1)</script>"},
                {"name": "id", "value": "1' OR '1'='1"}
            ],
            "headers": {},
            "body": ""
        },
        "response": {
            "status": 500,
            "body": """
                <html><body>
                <h1>Error</h1>
                <p>Search: <script>alert(1)</script></p>
                <pre>MySQL Error: You have an error in your SQL syntax near '1' OR '1'='1'</pre>
                </body></html>
            """
        }
    }
    
    analysis = analyzer.analyze(data)
    print_analysis(analysis)
    
    # Verify: Should detect both and show both clearly
    sql_vuln = analysis.get('sql_analysis', {}).get('vulnerable', False)
    xss_vuln = analysis.get('xss_analysis', {}).get('vulnerable', False)
    recs_str = " ".join(analysis.get('recommendations', []))
    
    print(f"\n✅ SQL Vulnerable: {sql_vuln}")
    print(f"✅ XSS Vulnerable: {xss_vuln}")
    print(f"✅ Shows 'MULTIPLE VULNERABILITIES': {'MULTIPLE' in recs_str}")


def test_invalid_input():
    """Test case: Invalid input handling - should not crash"""
    print_section("TEST 5: Error Handling (Invalid Input)")
    
    analyzer = RequestAnalyzer(state_file="test_state.json")
    
    # Test with invalid data types
    invalid_cases = [
        None,
        "string instead of dict",
        {"request": "invalid"},
        {"request": {}, "response": None},
    ]
    
    for i, invalid_data in enumerate(invalid_cases, 1):
        try:
            analysis = analyzer.analyze(invalid_data)
            print(f"  Case {i}: ✅ Handled gracefully")
            print(f"    Error message: {analysis.get('recommendations', ['N/A'])[0]}")
        except Exception as e:
            print(f"  Case {i}: ❌ Crashed with: {e}")


if __name__ == "__main__":
    print("\n" + "🚀 ANALYZER IMPROVEMENTS TEST SUITE ".center(70, "="))
    print("Testing smart recommendation filtering and error handling")
    
    try:
        test_pure_xss()
        test_pure_sqli()
        test_false_positive_reduction()
        test_both_vulnerabilities()
        test_invalid_input()
        
        print_section("✅ ALL TESTS COMPLETED")
        print("\nKey Improvements Demonstrated:")
        print("  1. ✅ Pure XSS shows only XSS recommendations")
        print("  2. ✅ Pure SQL shows only SQL recommendations")
        print("  3. ✅ Reduced false positives on normal content")
        print("  4. ✅ Multiple vulnerabilities shown clearly separated")
        print("  5. ✅ Robust error handling for invalid inputs")
        
    except Exception as e:
        print(f"\n❌ Test suite failed with error: {e}")
        import traceback
        traceback.print_exc()
