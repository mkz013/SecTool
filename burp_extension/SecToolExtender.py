# -*- coding: utf-8 -*-
# burp_extension/SecToolExtender.py
from burp import IBurpExtender, IContextMenuFactory
from javax.swing import JMenuItem
from java.net import URL, HttpURLConnection
from java.io import DataOutputStream
from java.lang import Thread, Runnable
import json


class BurpExtender(IBurpExtender, IContextMenuFactory):
    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("SecTool Tracker Integration")
        callbacks.registerContextMenuFactory(self)
        print("🚀 SecTool Extension Loaded. Ready to send traffic to localhost:8083")

    def createMenuItems(self, invocation):
        self.context = invocation
        menu_list = []
        menu_item = JMenuItem("🚀 Send to SecTool Tracker")
        menu_item.addActionListener(self.menu_clicked)
        menu_list.append(menu_item)
        return menu_list

    def menu_clicked(self, event):
        messages = self.context.getSelectedMessages()
        if not messages:
            return

        for message in messages:
            # Run in background to prevent Burp UI freezing
            Thread(SenderRunnable(self._helpers, message)).start()


class SenderRunnable(Runnable):
    def __init__(self, helpers, message_info):
        self.helpers = helpers
        self.message_info = message_info
        self.target_url = "http://127.0.0.1:8083/api/analyze"

    def run(self):
        try:
            http_service = self.message_info.getHttpService()
            request_info = self.helpers.analyzeRequest(http_service, self.message_info.getRequest())

            # Parse Request Metadata
            req_url = str(request_info.getUrl())
            req_method = request_info.getMethod()
            req_headers = list(request_info.getHeaders())

            # Extract Raw Request Body (CRITICAL FIX)
            req_offset = request_info.getBodyOffset()
            req_bytes = self.message_info.getRequest()
            req_body = self.helpers.bytesToString(req_bytes[req_offset:])

            # Parse Response (if available)
            resp_body = ""
            resp_headers = []
            resp_status = 0
            if self.message_info.getResponse():
                response_info = self.helpers.analyzeResponse(self.message_info.getResponse())
                resp_status = response_info.getStatusCode()
                resp_headers = list(response_info.getHeaders())

                resp_offset = response_info.getBodyOffset()
                resp_bytes = self.message_info.getResponse()
                resp_body = self.helpers.bytesToString(resp_bytes[resp_offset:])

            # Extract Parameters
            params = []
            for param in request_info.getParameters():
                params.append({
                    "name": param.getName(),
                    "value": param.getValue(),
                    "type": param.getType()  # 0=URL, 1=Body, 2=Cookie
                })

            payload = {
                "request": {
                    "url": req_url,
                    "method": req_method,
                    "headers": req_headers,
                    "parameters": params,
                    "body": req_body  # Added request body to payload
                },
                "response": {
                    "status": resp_status,
                    "headers": resp_headers,
                    "body": resp_body
                }
            }

            self.send_webhook(payload)
        except Exception as e:
            print("SecTool Request Parsing Error: " + str(e))

    def send_webhook(self, data):
        try:
            url = URL(self.target_url)
            conn = url.openConnection()
            conn.setRequestMethod("POST")
            conn.setRequestProperty("Content-Type", "application/json")
            conn.setDoOutput(True)
            conn.setConnectTimeout(2000)  # Fail fast if TUI is closed

            json_data = json.dumps(data)
            output_stream = DataOutputStream(conn.getOutputStream())

            # CRITICAL FIX: Safe encoding for payloads with non-ASCII chars
            output_stream.write(json_data.encode("UTF-8"))
            output_stream.flush()
            output_stream.close()

            # Read response to complete the HTTP transaction
            conn.getResponseCode()
        except Exception as e:
            print("SecTool Connection Error: Could not connect to 8083. Is the terminal running?")