import io
import unittest

from app import app, scan_text, add_text_locations, extract_document, scan_document_segments, luhn_valid


class LeakGuardTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    def test_email_detection(self):
        self.assertTrue(any(x["type"] == "Email address" for x in scan_text("Contact test@example.com")))

    def test_credential_detection(self):
        self.assertTrue(any(x["type"] == "API key / token / password value" for x in scan_text("API_KEY=demo_secret")))

    def test_context_keyword_detection(self):
        self.assertTrue(any(x["type"] == "Confidentiality keyword" for x in scan_text("This is confidential")))

    def test_line_number_for_pasted_text(self):
        text = "ordinary line\nContact test@example.com"
        result = add_text_locations(text, scan_text(text))
        email = next(x for x in result if x["type"] == "Email address")
        self.assertEqual(email["line"], 2)
        self.assertEqual(email["location"], "Line 2")

    def test_upload_txt_with_location(self):
        data = b"Normal text\nEmail: test@example.com\nPassword: demoPass123"
        response = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(data), "sample.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        body = response.get_json()
        self.assertEqual(body["filename"], "sample.txt")
        self.assertTrue(any(x["location"] == "Line 2" for x in body["findings"]))

    def test_reject_unsupported_extension(self):
        response = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(b"hello"), "sample.exe")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)

    def test_text_scan_endpoint(self):
        response = self.client.post("/scan", json={"text": "Email test@example.com"})
        self.assertEqual(response.status_code, 200)
        self.assertGreaterEqual(response.get_json()["count"], 1)

    def test_credit_card_luhn_validation(self):
        self.assertTrue(luhn_valid("4111 1111 1111 1111"))
        self.assertFalse(luhn_valid("4111 1111 1111 1112"))

    def test_invalid_card_candidate_is_not_reported(self):
        self.assertFalse(any(x["type"] == "Credit-card-like number" for x in scan_text("4111 1111 1111 1112")))

    def test_scan_endpoint_masks_sensitive_value(self):
        response = self.client.post("/scan", json={"text": "Contact test@example.com"})
        finding = next(x for x in response.get_json()["findings"] if x["type"] == "Email address")
        self.assertNotEqual(finding["matched"], "test@example.com")
        self.assertIn("•", finding["matched"])

    def test_upload_windows_path_filename_is_normalized(self):
        response = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(b"hello"), "C:/temp/sample.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["filename"], "sample.txt")



    def test_dashboard_renders(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"Sensitive Data Scanner", response.data)

    def test_scan_endpoint_caps_input_length(self):
        response = self.client.post("/scan", json={"text": "a" * 100_500})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["characters"], 100_000)

    def test_upload_requires_file(self):
        response = self.client.post("/upload", data={}, content_type="multipart/form-data")
        self.assertEqual(response.status_code, 400)

    def test_upload_rejects_oversized_request(self):
        payload = b"x" * (10 * 1024 * 1024 + 1)
        response = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(payload), "large.txt")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 413)

    def test_log_upload_reports_physical_line(self):
        data = b"first line\\nsecond line with test@example.com"
        response = self.client.post(
            "/upload",
            data={"file": (io.BytesIO(data), "sample.log")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 200)
        self.assertTrue(any(
            item["type"] == "Email address" and item["location"] == "Line 2"
            for item in response.get_json()["findings"]
        ))


if __name__ == "__main__":
    unittest.main()
