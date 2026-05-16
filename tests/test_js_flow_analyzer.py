import unittest

from apisec.js_analyzer import extract_endpoints
from apisec.js_flow_analyzer import JSFlowAnalyzer


class JSFlowAnalyzerTests(unittest.TestCase):
    def setUp(self):
        self.analyzer = JSFlowAnalyzer()

    def test_direct_xss(self):
        result = self.analyzer.analyze("el.innerHTML = location.hash", "https://example.test/app.js")
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["confidence"], "high")
        self.assertEqual(flows[0]["source"], "location.hash")
        self.assertEqual(flows[0]["sink"], "innerHTML")
        self.assertEqual(flows[0]["vulnerability_type"], "dom_xss")

    def test_false_positive_not_reported(self):
        result = self.analyzer.analyze("var test = 'debug'; console.log(test)")

        self.assertEqual(result["flows"], [])
        self.assertGreaterEqual(result["false_positives_avoided"], 0)

    def test_id_param_not_reported(self):
        code = "const id = '123'; fetch('/user/' + id)"
        result = self.analyzer.analyze(code)

        self.assertEqual(result["flows"], [])

    def test_variable_flow_is_medium_confidence(self):
        code = "let x = location.search; document.querySelector('#r').innerHTML = x;"
        result = self.analyzer.analyze(code)
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["confidence"], "medium")
        self.assertEqual(flows[0]["via"], "variable:x")

    def test_function_return_flow_is_medium_confidence(self):
        code = "function getParam() { return location.search; }; el.innerHTML = getParam();"
        result = self.analyzer.analyze(code)
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["confidence"], "medium")
        self.assertEqual(flows[0]["via"], "function:getParam")

    def test_template_literal_with_direct_source_is_high_confidence(self):
        code = "el.innerHTML = `<img src=${location.hash}>`;"
        result = self.analyzer.analyze(code)
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["confidence"], "high")
        self.assertEqual(flows[0]["via"], "direct_source")

    def test_urlsearchparams_to_redirect_is_tracked(self):
        code = """
        const returnUrl = new URLSearchParams(location.search).get('redirect');
        location.assign(returnUrl);
        """
        result = self.analyzer.analyze(code)
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["vulnerability_type"], "open_redirect")
        self.assertEqual(flows[0]["confidence"], "medium")

    def test_prototype_pollution_pattern_is_tracked(self):
        code = """
        const query = location.hash.slice(1);
        Object.assign({}, JSON.parse(query));
        """
        result = self.analyzer.analyze(code)
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["vulnerability_type"], "prototype_pollution")
        self.assertEqual(flows[0]["confidence"], "medium")

    def test_postmessage_data_to_innerhtml_is_tracked(self):
        code = """
        window.addEventListener('message', function(event) {
          el.innerHTML = event.data;
        });
        """
        result = self.analyzer.analyze(code)
        flows = result["flows"]

        self.assertEqual(len(flows), 1)
        self.assertEqual(flows[0]["source"], "postMessage data")

    def test_contextual_endpoint_extraction_ignores_isolated_strings(self):
        code = """
        const api = "/api/v1/users";
        const path = "/test";
        fetch("/graphql");
        axios.get("/api/items");
        """
        endpoints = extract_endpoints(code, base_url="https://example.test/")

        self.assertIn("https://example.test/graphql", endpoints)
        self.assertIn("https://example.test/api/items", endpoints)
        self.assertNotIn("https://example.test/api/v1/users", endpoints)
        self.assertNotIn("https://example.test/test", endpoints)


if __name__ == "__main__":
    unittest.main()
