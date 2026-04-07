# sectool_core/xss_engine.py
class XssEngine:
    def analyze(self, request, response):
        body = response.get('body', '')
        parameters = request.get('parameters', [])

        if not body or not parameters:
            return {"vulnerable": False, "reflections": []}

        reflections = []
        for param in parameters:
            val = param.get('value', '')
            # Only check values longer than 3 chars to avoid false positives (like reflecting "1" or "id")
            if val and len(val) > 3 and val in body:
                reflections.append(param.get('name'))

        vulnerable = len(reflections) > 0

        return {
            "vulnerable": vulnerable,
            "reflections": reflections,
            "context": "Needs manual tag testing" if vulnerable else "None"
        }