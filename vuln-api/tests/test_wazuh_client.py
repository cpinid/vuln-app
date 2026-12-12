import pytest
from unittest.mock import patch, MagicMock
from app.services import wazuhService
import requests

def test_get_auth_header():
    headers = wazuhService.get_auth_header("user", "password")
    assert "Authorization" in headers
    assert headers["Authorization"].startswith("Basic ")
    assert headers["Content-Type"] == "application/json"

@patch("app.services.wazuhService.requests.post")
@patch("app.services.wazuhService.requests.delete")
def test_fetch_all_vulns_success(mock_delete, mock_post):
    # Simulamos 2 páginas de resultados
    mock_post_page1 = MagicMock()
    mock_post_page1.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": [{"_source": {"vuln_id": "1"}}, {"_source": {"vuln_id": "2"}}]}
    }
    
    mock_post_page2 = MagicMock()
    mock_post_page2.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": [{"_source": {"vuln_id": "3"}}]}
    }

    mock_post_page3 = MagicMock()
    mock_post_page3.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": []}
    }

    mock_post.side_effect = [mock_post_page1, mock_post_page2, mock_post_page3]

    # Al ser un generador (yield), lo convertimos a lista
    batches = list(wazuhService.fetch_all_vulns("https://localhost", "user", "pass"))
    
    # Aplanamos los lotes (batches) para verificar el resultado final
    results = [item for batch in batches for item in batch]
    
    assert len(results) == 3
    assert results == [{"vuln_id": "1"}, {"vuln_id": "2"}, {"vuln_id": "3"}]
    assert mock_post.call_count == 3
    mock_delete.assert_called_once()

@patch("app.services.wazuhService.requests.post")
@patch("app.services.wazuhService.requests.delete")
def test_fetch_all_vulns_delete_exception(mock_delete, mock_post):
    mock_post_page1 = MagicMock()
    mock_post_page1.json.return_value = {
        "_scroll_id": "scroll_123",
        "hits": {"hits": []}
    }
    mock_post.side_effect = [mock_post_page1]
    mock_delete.side_effect = Exception("Delete failed")

    # Evaluamos el generador
    batches = list(wazuhService.fetch_all_vulns("https://localhost", "user", "pass"))
    results = [item for batch in batches for item in batch]
    
    assert len(results) == 0
    mock_delete.assert_called_once()

@patch("app.services.wazuhService.requests.post")
def test_fetch_all_vulns_post_exception(mock_post):
    # Simulate a requests.exceptions.HTTPError
    mock_post.side_effect = requests.exceptions.HTTPError("Bad Request")

    with pytest.raises(requests.exceptions.HTTPError):
        # Even with yield, the exception should raise when evaluated
        list(wazuhService.fetch_all_vulns("https://localhost", "user", "pass"))

@patch("app.services.wazuhService.requests.get")
def test_test_connection_success(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    mock_resp.text = "OK"
    mock_get.return_value = mock_resp

    result = wazuhService.test_connection("https://localhost", "user", "pass")
    assert result is True

@patch("app.services.wazuhService.requests.get")
def test_test_connection_failure(mock_get):
    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = "Unauthorized"
    mock_get.return_value = mock_resp

    result = wazuhService.test_connection("https://localhost", "user", "pass")
    assert result is False

@patch("app.services.wazuhService.requests.get")
def test_test_connection_exception(mock_get):
    mock_get.side_effect = requests.exceptions.ConnectionError("Connection Refused")

    # test_connection ahora lanza ConnectionError en vez de devolver False
    with pytest.raises(ConnectionError):
        wazuhService.test_connection("https://localhost", "user", "pass")