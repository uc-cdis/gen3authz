import asyncio
import time
from unittest import mock

import httpx2
import pytest

from gen3authz.client.arborist.async_client import ArboristClient as AsyncClient
from gen3authz.client.arborist.client import ArboristClient


@pytest.fixture(scope="session")
def arborist_base_url():
    """
    DON'T end with slash (because of usage in other fixtures). Anything else should be
    fine.
    """
    return ""


@pytest.fixture(scope="session", params=["async", "sync"])
def use_async(request):
    return request.param == "async"


@pytest.fixture(scope="session")
def arborist_client(arborist_base_url, use_async):
    if use_async:
        return AsyncClient(arborist_base_url=arborist_base_url)
    else:
        return ArboristClient(arborist_base_url=arborist_base_url)


@pytest.fixture(scope="session")
def mock_arborist_request(request, arborist_base_url, use_async):
    root = arborist_base_url

    def do_patch(response_mapping):
        defaults = {(root + "/health"): {"GET": (200, "OK")}}
        defaults.update(response_mapping)
        response_mapping = defaults

        def response_for(method, url, *args, **kwargs):
            method = method.upper()
            mocked_response = mock.MagicMock(httpx2.Response)
            if url not in response_mapping:
                mocked_response.status_code = 404
                mocked_response.text = "NOT FOUND"
            elif method not in response_mapping[url]:
                mocked_response.status_code = 405
                mocked_response.text = "METHOD NOT ALLOWED"
            else:
                code, content = response_mapping[url][method]
                mocked_response.status_code = code
                # Handle 204 No Content - calling .json() should raise ValueError
                if code == 204:
                    mocked_response.text = ""
                    mocked_response.json.side_effect = ValueError(
                        "No JSON content in 204 response"
                    )
                elif isinstance(content, dict):
                    mocked_response.json.return_value = content
                else:
                    mocked_response.text = content
            return mocked_response

        if use_async:

            async def async_response_for(method, url, *args, **kwargs):
                await asyncio.sleep(0)
                return response_for(method, url, *args, **kwargs)

            mocked_method = mock.MagicMock(side_effect=async_response_for)
            patch_method = mock.patch(
                "gen3authz.client.arborist.client.httpx2.AsyncClient.request",
                mocked_method,
            )
        else:
            mocked_method = mock.MagicMock(side_effect=response_for)
            patch_method = mock.patch(
                "gen3authz.client.arborist.client.httpx2.Client.request", mocked_method
            )
        patch_method.start()
        request.addfinalizer(patch_method.stop)
        return mocked_method

    return do_patch


@pytest.fixture(autouse=True)
def no_backoff_delay(monkeypatch):
    """
    The ``backoff`` library uses ``time.sleep`` to implement the wait. Patch this to
    disable actually waiting at all in the tests.
    """
    monkeypatch.setattr(time, "sleep", lambda _: None)


@pytest.fixture
def timeout_client_cls():
    """Fixture providing a client class that always raises httpx2.TimeoutException."""

    class _TimeoutClient:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

        async def request(self, *args, **kwargs):
            raise httpx2.TimeoutException("simulated timeout")

    return _TimeoutClient
