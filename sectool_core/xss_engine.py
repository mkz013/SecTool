# sectool_core/xss_engine.py
import json
import re
from typing import Dict, List, Any, Optional
from urllib.parse import unquote
from collections import defaultdict


class XSSEngine:
    def __init__(self, payloads_file="payloads/xss.json"):
        """Initialize XSS Engine with payload library"""
        self.payloads_library = self.load_payloads(payloads_file)
        self.test_results = {}
        self.context_signatures = {
            "html_body": [
                r"<[^>]*{payload}[^>]*>",
                r">[^<]*{payload}[^<]*<"
            ],
            "html_attribute": [
                r'=\s*["\']([^"\']*{payload}[^"\']*)["\']',
                r'=\s*([^\s>]*{payload}[^\s>]*)'
            ],
            "javascript_block": [
                r'<script[^>]*>.*?{payload}.*?</script>',
                r'<script[^>]*>.*?{payload}',
                r'<script[^>]*>\s*//\s*{payload}'
            ],
            "javascript_string": [
                r'["\']([^"\']*{payload}[^"\']*)["\']',
                r'`([^`]*{payload}[^`]*)`'
            ],
            "url_param": [
                r'[?&]{payload}=[^&]*',
                r'#.*?{payload}'
            ],
            "css_block": [
                r'<style[^>]*>.*?{payload}.*?</style>',
                r'style=["\'][^"\']*{payload}[^"\']*["\']'
            ],
            "comment_block": [
                r'<!--.*?{payload}.*?-->',
                r'/\*.*?{payload}.*?\*/'
            ]
        }

    def load_payloads(self, payloads_file: str) -> Dict:
        """Load XSS payload library from JSON file"""
        try:
            with open(payloads_file, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            # Return default structure if file not found
            return self.get_default_payloads()
        except json.JSONDecodeError:
            print("Error: Invalid payloads.json format")
            return self.get_default_payloads()

    def get_default_payloads(self) -> Dict:
        """Return default payload structure"""
        return {
            "payloads": [
                {
                    "id": "D001",
                    "name": "Basic Canary",
                    "payload": "S3C_T00L_C4N4RY",
                    "level": 1,
                    "weight": 10,
                    "interaction": "no_user_interaction",
                    "category": "discovery",
                    "technique": "reflection_detection",
                    "tags": ["passive", "discovery"]
                },
                {
                    "id": "A001",
                    "name": "Basic Alert",
                    "payload": "<script>alert(1)</script>",
                    "level": 2,
                    "weight": 20,
                    "interaction": "no_user_interaction",
                    "category": "basic_alert",
                    "tags": ["alert", "basic"]
                }
            ],
            "testing_strategy": {
                "level_1": "Passive/Discovery",
                "level_2": "Basic Alerts"
            }
        }

    def analyze(self, request: Dict, response: Dict) -> Dict:
        """
        Comprehensive XSS analysis with context detection and weighting

        Args:
            request: Request dictionary with url, method, parameters, headers
            response: Response dictionary with body, status, headers

        Returns:
            Analysis results with vulnerability assessment, reflections, recommendations
        """
        body = response.get('body', '')
        status = response.get('status', 0)
        parameters = request.get('parameters', [])
        url = request.get('url', '')

        if not body or not parameters:
            return self.get_empty_analysis()

        # Track all findings
        findings = []
        working_payloads = []
        reflections_by_param = defaultdict(list)

        # Analyze each parameter
        for param in parameters:
            param_name = param.get('name', '')
            param_value = param.get('value', '')

            # Skip empty parameters
            if not param_value or len(param_value) < 3:
                continue

            # Check for reflection
            reflection_result = self.check_reflection(param_value, body, url)

            if reflection_result['reflected']:
                findings.append({
                    'parameter': param_name,
                    'value': param_value[:50],
                    'context': reflection_result['context'],
                    'confidence': reflection_result['confidence'],
                    'reflection_type': reflection_result['type']
                })

                reflections_by_param[param_name].append(reflection_result)

        # Determine if vulnerable
        vulnerable = len(findings) > 0

        # Calculate severity based on findings
        severity = self.calculate_severity(findings)

        # Generate recommendations based on context
        recommendations = self.generate_recommendations(findings)

        # Get payload suggestions
        payload_suggestions = self.get_payload_suggestions(findings, working_payloads)

        return {
            "vulnerable": vulnerable,
            "severity": severity['level'],
            "severity_score": severity['score'],
            "confidence": self.calculate_confidence(findings),
            "reflections": findings,
            "reflected_params": list(set([f['parameter'] for f in findings])),
            "contexts_detected": list(set([f['context'] for f in findings if f['context'] != 'unknown'])),
            "recommendations": recommendations,
            "payload_suggestions": payload_suggestions,
            "summary": self.generate_summary(findings, vulnerable),
            "detailed_analysis": {
                "total_params_tested": len(parameters),
                "reflections_found": len(findings),
                "unique_contexts": len(set([f['context'] for f in findings])),
                "highest_confidence": max([f['confidence'] for f in findings]) if findings else 0
            }
        }

    def check_reflection(self, payload: str, response_body: str, url: str = "") -> Dict:
        """
        Check if payload is reflected in response and determine context

        Returns:
            Dictionary with reflection details, context, confidence
        """
        result = {
            'reflected': False,
            'context': 'unknown',
            'confidence': 0,
            'type': 'none',
            'encoded': False,
            'location': None
        }

        # Check for exact match (unencoded)
        if payload in response_body:
            result['reflected'] = True
            result['confidence'] = 0.8
            result['type'] = 'exact'
            result['location'] = response_body.find(payload)

            # Determine context
            result['context'] = self.determine_context(response_body, payload)

            # Check if encoded
            encoded_payload = self.url_encode(payload)
            if encoded_payload in response_body:
                result['encoded'] = True
                result['confidence'] = 0.6

        # Check for encoded reflection
        elif self.url_encode(payload) in response_body:
            result['reflected'] = True
            result['confidence'] = 0.6
            result['type'] = 'url_encoded'
            result['encoded'] = True
            result['context'] = self.determine_context(response_body, self.url_encode(payload))

        # Check for HTML entity encoded
        elif self.html_encode(payload) in response_body:
            result['reflected'] = True
            result['confidence'] = 0.5
            result['type'] = 'html_encoded'
            result['encoded'] = True
            result['context'] = self.determine_context(response_body, self.html_encode(payload))

        # Check for partial reflection (substrings)
        elif any(part in response_body for part in self.extract_parts(payload)):
            result['reflected'] = True
            result['confidence'] = 0.3
            result['type'] = 'partial'
            result['context'] = 'unknown'

        return result

    def determine_context(self, response_body: str, payload: str) -> str:
        """Determine where the payload is reflected in the response"""
        # Escape payload for regex
        escaped_payload = re.escape(payload)

        for context, patterns in self.context_signatures.items():
            for pattern in patterns:
                regex = pattern.format(payload=escaped_payload)
                if re.search(regex, response_body, re.IGNORECASE | re.DOTALL):
                    return context

        # Additional context detection heuristics
        pos = response_body.find(payload)
        if pos > 0:
            before = response_body[max(0, pos - 50):pos]
            after = response_body[pos + len(payload):pos + len(payload) + 50]

            # Check for attribute context
            if '="' in before or "='" in before:
                return "html_attribute"
            # Check for script context
            elif '<script' in before.lower():
                return "javascript_block"
            # Check for URL context
            elif '?' in before or '&' in before:
                return "url_param"
            # Check for HTML body
            elif '>' in before and '<' in after:
                return "html_body"

        return "unknown"

    def calculate_severity(self, findings: List[Dict]) -> Dict:
        """Calculate severity based on findings and context"""
        if not findings:
            return {"level": "none", "score": 0}

        # Severity scoring
        context_weights = {
            "javascript_block": 90,
            "html_attribute": 70,
            "javascript_string": 75,
            "html_body": 50,
            "url_param": 40,
            "css_block": 30,
            "comment_block": 20,
            "unknown": 25
        }

        confidence_weights = {
            0.8: 1.0,  # High confidence
            0.6: 0.7,  # Medium confidence
            0.3: 0.4,  # Low confidence
            0.0: 0.1  # No confidence
        }

        total_score = 0
        for finding in findings:
            context = finding.get('context', 'unknown')
            confidence = finding.get('confidence', 0)

            base_score = context_weights.get(context, 25)
            confidence_multiplier = confidence_weights.get(confidence, 0.3)

            score = base_score * confidence_multiplier
            total_score = max(total_score, score)  # Take highest score

        # Determine severity level
        if total_score >= 80:
            level = "critical"
        elif total_score >= 60:
            level = "high"
        elif total_score >= 40:
            level = "medium"
        elif total_score >= 20:
            level = "low"
        else:
            level = "info"

        return {"level": level, "score": total_score}

    def calculate_confidence(self, findings: List[Dict]) -> str:
        """Calculate overall confidence in findings"""
        if not findings:
            return "none"

        avg_confidence = sum([f['confidence'] for f in findings]) / len(findings)

        if avg_confidence >= 0.7:
            return "high"
        elif avg_confidence >= 0.4:
            return "medium"
        else:
            return "low"

    def generate_recommendations(self, findings: List[Dict]) -> List[str]:
        """Generate actionable recommendations based on findings"""
        recommendations = []

        if not findings:
            recommendations.append("No direct reflections found. Check for:")
            recommendations.append("  - DOM-based XSS (examine JavaScript code)")
            recommendations.append("  - JSON/XML responses that might be parsed")
            recommendations.append("  - HTTP headers (User-Agent, Referer)")
            return recommendations

        # Context-specific recommendations
        contexts = set([f['context'] for f in findings])

        if 'html_body' in contexts:
            recommendations.append("📝 HTML Body Context Found:")
            recommendations.append("  → Try: <script>alert(1)</script>")
            recommendations.append("  → Try: <img src=x onerror=alert(1)>")
            recommendations.append("  → Try: <svg onload=alert(1)>")

        if 'html_attribute' in contexts:
            recommendations.append("🏷️ HTML Attribute Context Found:")
            recommendations.append("  → Break attribute: \" onmouseover=alert(1) \"")
            recommendations.append("  → Break attribute: ' onfocus=alert(1) '")
            recommendations.append("  → Add event: autofocus onfocus=alert(1)")

        if 'javascript_block' in contexts:
            recommendations.append("📜 JavaScript Block Context Found:")
            recommendations.append("  → String break: ';alert(1);//")
            recommendations.append("  → String break: \";alert(1);//")
            recommendations.append("  → Template literal: ${alert(1)}")

        if 'javascript_string' in contexts:
            recommendations.append("🔤 JavaScript String Context Found:")
            recommendations.append("  → Escape: \\';alert(1);//")
            recommendations.append("  → Escape: \\\";alert(1);//")
            recommendations.append("  → Unicode: \\u0061lert(1)")

        if 'url_param' in contexts:
            recommendations.append("🔗 URL Parameter Context Found:")
            recommendations.append("  → JavaScript pseudo: javascript:alert(1)")
            recommendations.append("  → Data URI: data:text/html,<script>alert(1)</script>")

        # WAF Bypass recommendations for encoded reflections
        encoded_findings = [f for f in findings if f.get('encoded')]
        if encoded_findings:
            recommendations.append("🛡️ WAF Bypass Suggestions:")
            recommendations.append("  → Double encoding: %253Cscript%253Ealert(1)%253C/script%253E")
            recommendations.append("  → Case variation: <ScRiPt>alert(1)</ScRiPt>")
            recommendations.append("  → Line breaks: <script\\n>alert(1)</script>")
            recommendations.append("  → Null byte: <scri%00pt>alert(1)</scri%00pt>")

        return recommendations

    def get_payload_suggestions(self, findings: List[Dict], working_payloads: List[str]) -> List[Dict]:
        """Get relevant payload suggestions based on context"""
        suggestions = []

        if not findings:
            # Return discovery payloads
            for payload in self.payloads_library.get('payloads', []):
                if payload.get('level') == 1:
                    suggestions.append({
                        'id': payload.get('id'),
                        'name': payload.get('name'),
                        'payload': payload.get('payload'),
                        'purpose': payload.get('purpose', 'Discovery testing'),
                        'weight': payload.get('weight', 10)
                    })
                    if len(suggestions) >= 5:
                        break
        else:
            # Get context-specific payloads
            contexts = set([f['context'] for f in findings])

            for payload in self.payloads_library.get('payloads', []):
                # Match payloads to context
                tags = payload.get('tags', [])
                payload_context = self.map_tags_to_context(tags)

                if any(ctx in payload_context for ctx in contexts):
                    suggestions.append({
                        'id': payload.get('id'),
                        'name': payload.get('name'),
                        'payload': payload.get('payload'),
                        'purpose': payload.get('purpose', 'Context-specific test'),
                        'level': payload.get('level', 2),
                        'weight': payload.get('weight', 20)
                    })

                    if len(suggestions) >= 10:
                        break

        return suggestions

    def map_tags_to_context(self, tags: List[str]) -> List[str]:
        """Map payload tags to XSS contexts"""
        mapping = {
            'script': ['javascript_block', 'html_body'],
            'img': ['html_body', 'html_attribute'],
            'svg': ['html_body'],
            'iframe': ['html_body'],
            'attribute': ['html_attribute'],
            'event': ['html_attribute', 'javascript_block'],
            'javascript': ['javascript_block', 'javascript_string', 'url_param'],
            'body': ['html_body'],
            'url': ['url_param'],
            'bypass': ['all']
        }

        contexts = []
        for tag in tags:
            if tag in mapping:
                contexts.extend(mapping[tag])

        return list(set(contexts)) if contexts else ['unknown']

    def generate_summary(self, findings: List[Dict], vulnerable: bool) -> str:
        """Generate human-readable summary"""
        if not vulnerable:
            return "No XSS reflections detected in tested parameters."

        param_count = len(set([f['parameter'] for f in findings]))
        contexts = set([f['context'] for f in findings if f['context'] != 'unknown'])

        summary = f"Found {len(findings)} reflection(s) across {param_count} parameter(s)"

        if contexts:
            summary += f" in {', '.join(contexts)} context(s)"

        high_conf = len([f for f in findings if f['confidence'] >= 0.7])
        if high_conf > 0:
            summary += f". {high_conf} high-confidence reflection(s) detected."
        else:
            summary += ". Low-confidence reflections - manual verification recommended."

        return summary

    def get_empty_analysis(self) -> Dict:
        """Return empty analysis result"""
        return {
            "vulnerable": False,
            "severity": "none",
            "severity_score": 0,
            "confidence": "none",
            "reflections": [],
            "reflected_params": [],
            "contexts_detected": [],
            "recommendations": ["No parameters found to test. Check URL parameters, POST data, and headers."],
            "payload_suggestions": [],
            "summary": "No injectable parameters detected.",
            "detailed_analysis": {
                "total_params_tested": 0,
                "reflections_found": 0,
                "unique_contexts": 0,
                "highest_confidence": 0
            }
        }

    def url_encode(self, payload: str) -> str:
        """URL encode a payload"""
        import urllib.parse
        return urllib.parse.quote(payload)

    def html_encode(self, payload: str) -> str:
        """HTML entity encode a payload"""
        import html
        return html.escape(payload)

    def extract_parts(self, payload: str) -> List[str]:
        """Extract parts of payload for partial matching"""
        parts = []

        # Extract alphanumeric sequences
        for match in re.finditer(r'[a-zA-Z0-9_]{4,}', payload):
            parts.append(match.group())

        # Extract tag names
        for match in re.finditer(r'<(\w+)', payload):
            parts.append(f"<{match.group(1)}")

        return list(set(parts))

    def get_payload_by_id(self, payload_id: str) -> Optional[Dict]:
        """Get payload details by ID"""
        for payload in self.payloads_library.get('payloads', []):
            if payload.get('id') == payload_id:
                return payload
        return None

    def get_payloads_by_level(self, level: int) -> List[Dict]:
        """Get all payloads at a specific level"""
        return [
            p for p in self.payloads_library.get('payloads', [])
            if p.get('level') == level
        ]

    def get_payloads_by_tag(self, tag: str) -> List[Dict]:
        """Get payloads by tag"""
        return [
            p for p in self.payloads_library.get('payloads', [])
            if tag in p.get('tags', [])
        ]

    def calculate_risk_score(self, findings: List[Dict]) -> Dict:
        """Calculate overall risk score for reporting"""
        if not findings:
            return {"score": 0, "risk": "none", "factors": []}

        risk_factors = []
        score = 0

        # Context risk weighting
        context_risk = {
            "javascript_block": 10,
            "html_attribute": 8,
            "javascript_string": 7,
            "html_body": 5,
            "url_param": 3
        }

        for finding in findings:
            context = finding.get('context', 'unknown')
            if context in context_risk:
                score += context_risk[context]
                risk_factors.append(f"Reflection in {context}")

        # Confidence factor
        high_conf_count = len([f for f in findings if f['confidence'] >= 0.7])
        if high_conf_count > 0:
            score += high_conf_count * 5
            risk_factors.append(f"{high_conf_count} high-confidence reflection(s)")

        # Cap at 100
        score = min(score, 100)

        # Determine risk level
        if score >= 70:
            risk = "critical"
        elif score >= 50:
            risk = "high"
        elif score >= 30:
            risk = "medium"
        elif score >= 10:
            risk = "low"
        else:
            risk = "info"

        return {
            "score": score,
            "risk": risk,
            "factors": risk_factors
        }


# Integration with your existing analyzer
class XSSAnalyzer:
    """Wrapper for backward compatibility with existing code"""

    def __init__(self):
        self.engine = XSSEngine()

    def analyze_request_response(self, request: Dict, response: Dict) -> Dict:
        """Legacy method for compatibility"""
        return self.engine.analyze(request, response)

    def quick_check(self, param_value: str, response_body: str) -> bool:
        """Quick boolean check for XSS reflection"""
        result = self.engine.check_reflection(param_value, response_body)
        return result['reflected']