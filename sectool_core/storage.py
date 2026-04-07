# sectool_core/storage.py
import json
import os
from datetime import datetime
import uuid


class StorageManager:
    def __init__(self, storage_dir="sessions"):
        self.storage_dir = storage_dir
        os.makedirs(storage_dir, exist_ok=True)

    def save_request(self, request_data, analysis):
        """Save as JSON file"""
        session_id = str(uuid.uuid4())[:8]

        session = {
            'id': session_id,
            'timestamp': datetime.now().isoformat(),
            'url': request_data.get('request', {}).get('url', ''),
            'method': request_data.get('request', {}).get('method', ''),
            'request': request_data.get('request', {}),
            'response': request_data.get('response', {}),
            'analysis': analysis,
            'priority': analysis.get('priority', 'low')
        }

        # Save to file
        filepath = os.path.join(self.storage_dir, f"{session_id}.json")
        with open(filepath, 'w') as f:
            json.dump(session, f, indent=2)

        return session_id

    def get_sessions(self):
        """Get all session summaries"""
        sessions = []

        for filename in os.listdir(self.storage_dir):
            if filename.endswith('.json'):
                filepath = os.path.join(self.storage_dir, filename)
                with open(filepath, 'r') as f:
                    session = json.load(f)
                    sessions.append({
                        'id': session['id'],
                        'timestamp': session['timestamp'],
                        'url': session['url'],
                        'method': session['method'],
                        'priority': session.get('priority', 'low')
                    })

        # Sort by timestamp descending
        sessions.sort(key=lambda x: x['timestamp'], reverse=True)
        return sessions

    def get_session(self, session_id):
        """Get full session data"""
        filepath = os.path.join(self.storage_dir, f"{session_id}.json")

        if os.path.exists(filepath):
            with open(filepath, 'r') as f:
                return json.load(f)

        return None