"""
Run some basic tests that the methods on ``ArboristClient`` actually try to hit
the correct URLs on the arborist API.
"""

import pytest
import datetime
from gen3authz.client.arborist.errors import ArboristError, ArboristTimeoutError
from httpx2 import TimeoutException

pytestmark = pytest.mark.asyncio


async def test_get_resource_call(arborist_client, mock_arborist_request, use_async):
    mock_get = mock_arborist_request({"/resource/a/b/c": {"GET": (200, {"is": 789})}})
    if use_async:
        assert await arborist_client.get_resource("/a/b/c") == {"is": 789}
    else:
        assert arborist_client.get_resource("/a/b/c") == {"is": 789}
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + "/resource/a/b/c",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_delete_resource_call(arborist_client, mock_arborist_request, use_async):
    mock_delete = mock_arborist_request({"/resource/a/b/c": {"DELETE": (204, None)}})
    if use_async:
        assert await arborist_client.delete_resource("/a/b/c") == True
    else:
        assert arborist_client.delete_resource("/a/b/c") == True
    mock_delete.assert_called_with(
        "delete",
        arborist_client._base_url + "/resource/a/b/c",
        timeout=10,
    )


async def test_delete_resource_call_404_response(
    arborist_client, mock_arborist_request, use_async
):
    mock_delete = mock_arborist_request(
        {"/resource/a/b/c": {"DELETE": (404, "this is the 404 response")}}
    )
    if use_async:
        assert await arborist_client.delete_resource("/a/b/c") == True
    else:
        assert arborist_client.delete_resource("/a/b/c") == True
    mock_delete.assert_called_with(
        "delete",
        arborist_client._base_url + "/resource/a/b/c",
        timeout=10,
    )


async def test_delete_resource_call_other_response_code(
    arborist_client, mock_arborist_request, use_async
):
    mock_delete = mock_arborist_request(
        {"/resource/a/b/c": {"DELETE": (500, "this is the other response code")}}
    )
    if use_async:
        with pytest.raises(ArboristError):
            assert await arborist_client.delete_resource("/a/b/c") == True
    else:
        with pytest.raises(ArboristError):
            assert arborist_client.delete_resource("/a/b/c") == True
    mock_delete.assert_called_with(
        "delete",
        arborist_client._base_url + "/resource/a/b/c",
        timeout=10,
    )


async def test_list_policies_call(arborist_client, mock_arborist_request, use_async):
    mock_get = mock_arborist_request({"/policy/": {"GET": (200, {"is": 789})}})
    if use_async:
        assert await arborist_client.list_policies() == {"is": 789}
    else:
        assert arborist_client.list_policies() == {"is": 789}
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + "/policy/",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_policies_not_exist_call(
    arborist_client, mock_arborist_request, use_async
):
    mock_get = mock_arborist_request({"/policy/": {"GET": (200, {"is": 789})}})
    if use_async:
        assert await arborist_client.policies_not_exist(["foo-bar"]) == ["foo-bar"]
    else:
        assert arborist_client.policies_not_exist(["foo-bar"]) == ["foo-bar"]
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + "/policy/",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_create_resource_call(arborist_client, mock_arborist_request, use_async):
    mock_post = mock_arborist_request({"/resource/": {"POST": (200, {"is": 789})}})
    if use_async:
        assert await arborist_client.create_resource("/", {"name": "test"}) == {
            "is": 789
        }
    else:
        assert arborist_client.create_resource("/", {"name": "test"}) == {"is": 789}
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + "/resource/",
        data=None,
        json={"name": "test"},
        timeout=10,
    )


async def test_list_clients_call(arborist_client, mock_arborist_request, use_async):
    payload = {"clients": [{"id": "client-a"}]}
    mock_get = mock_arborist_request({"/client": {"GET": (200, payload)}})
    if use_async:
        assert await arborist_client.list_clients() == payload
    else:
        assert arborist_client.list_clients() == payload
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + "/client",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_list_clients_raises_on_error_response(
    arborist_client, mock_arborist_request, use_async
):
    mock_get = mock_arborist_request(
        {"/client": {"GET": (500, {"error": {"message": "could not list"}})}}
    )
    if use_async:
        with pytest.raises(ArboristError):
            await arborist_client.list_clients()
    else:
        with pytest.raises(ArboristError):
            arborist_client.list_clients()
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + "/client",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_get_client_call(arborist_client, mock_arborist_request, use_async):
    client_id = "client-123"
    mock_get = mock_arborist_request(
        {f"/client/{client_id}": {"GET": (200, {"id": client_id, "policies": []})}}
    )
    if use_async:
        assert await arborist_client.get_client(client_id) == {
            "id": client_id,
            "policies": [],
        }
    else:
        assert arborist_client.get_client(client_id) == {
            "id": client_id,
            "policies": [],
        }
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + f"/client/{client_id}",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_get_client_returns_none_for_404(
    arborist_client, mock_arborist_request, use_async
):
    client_id = "missing-client"
    mock_get = mock_arborist_request({f"/client/{client_id}": {"GET": (404, None)}})
    if use_async:
        assert await arborist_client.get_client(client_id) is None
    else:
        assert arborist_client.get_client(client_id) is None
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + f"/client/{client_id}",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_get_client_raises_on_error_response(
    arborist_client, mock_arborist_request, use_async
):
    client_id = "bad-client"
    mock_get = mock_arborist_request(
        {f"/client/{client_id}": {"GET": (500, {"error": {"message": "boom"}})}}
    )
    if use_async:
        with pytest.raises(ArboristError):
            await arborist_client.get_client(client_id)
    else:
        with pytest.raises(ArboristError):
            arborist_client.get_client(client_id)
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + f"/client/{client_id}",
        follow_redirects=True,
        params=None,
        timeout=10,
    )


async def test_create_role_call(arborist_client, mock_arborist_request, use_async):
    mock_post = mock_arborist_request({"/role/": {"POST": (200, {"is": 789})}})
    if use_async:
        assert await arborist_client.create_role({"id": "test"}) == {"is": 789}
    else:
        assert arborist_client.create_role({"id": "test"}) == {"is": 789}
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + "/role/",
        data=None,
        json={"id": "test"},
        timeout=10,
    )


async def test_create_policy(arborist_client, mock_arborist_request, use_async):
    mock_post = mock_arborist_request({"/policy/": {"POST": (200, {"is": 789})}})
    if use_async:
        assert await arborist_client.create_policy(
            {"id": "test", "resource_paths": ["/"], "role_ids": ["test"]}
        ) == {"is": 789}
    else:
        assert arborist_client.create_policy(
            {"id": "test", "resource_paths": ["/"], "role_ids": ["test"]}
        ) == {"is": 789}
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + "/policy/",
        data=None,
        json={"id": "test", "resource_paths": ["/"], "role_ids": ["test"]},
        timeout=10,
    )


async def test_create_policy_with_ctx(
    arborist_client, mock_arborist_request, use_async
):
    mock_post = mock_arborist_request({"/policy/": {"POST": (200, {"is": 789})}})
    with arborist_client.context(authz_provider="ttt"):
        if use_async:
            assert await arborist_client.create_policy(
                {"id": "test", "resource_paths": ["/"], "role_ids": ["test"]}
            ) == {"is": 789}
        else:
            assert arborist_client.create_policy(
                {"id": "test", "resource_paths": ["/"], "role_ids": ["test"]}
            ) == {"is": 789}
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + "/policy/",
        data=None,
        json={"id": "test", "resource_paths": ["/"], "role_ids": ["test"]},
        headers={"X-AuthZ-Provider": "ttt"},
        timeout=10,
    )


async def test_grant_user_policy(arborist_client, mock_arborist_request, use_async):
    username = "johnsmith"
    expires_at = int(
        datetime.datetime(
            year=2021,
            month=11,
            day=23,
            hour=9,
            minute=30,
            second=1,
            tzinfo=datetime.timezone.utc,
        ).timestamp()
    )
    mock_post = mock_arborist_request(
        {f"/user/{username}/policy": {"POST": (204, None)}}
    )
    if use_async:
        assert (
            await arborist_client.grant_user_policy(
                username, "test_policy", expires_at=expires_at
            )
            == 204
        )
    else:
        assert (
            arborist_client.grant_user_policy(
                username, "test_policy", expires_at=expires_at
            )
            == 204
        )
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + f"/user/{username}/policy",
        data=None,
        json={"policy": "test_policy", "expires_at": "2021-11-23T09:30:01Z"},
        timeout=10,
    )


@pytest.mark.parametrize("raise_on_error", [False, True])
async def test_revoke_user_policy(
    arborist_client, mock_arborist_request, use_async, raise_on_error
):
    """
    Arborist's policy revocation endpoint is called for the provided policy to revoke.
    """
    username = "johnsmith"
    mock_delete = mock_arborist_request(
        {f"/user/{username}/policy/test_policy": {"DELETE": (204, None)}}
    )
    result = arborist_client.revoke_user_policy(
        username, "test_policy", raise_on_error=raise_on_error
    )
    if use_async:
        result = await result
    assert result is True
    mock_delete.assert_called_with(
        "delete",
        arborist_client._base_url + f"/user/{username}/policy/test_policy",
        timeout=10,
    )


async def test_revoke_user_policy_error_returns_none(
    arborist_client, mock_arborist_request, use_async
):
    """
    By default, ``revoke_user_policy`` returns None when the policy could not be
    revoked.
    """
    username = "johnsmith"
    mock_arborist_request(
        {f"/user/{username}/policy/test_policy": {"DELETE": (400, "not assigned")}}
    )
    result = arborist_client.revoke_user_policy(username, "test_policy")
    if use_async:
        result = await result
    assert result is None


@pytest.mark.parametrize("code", [400, 401, 500])
async def test_revoke_user_policy_raise_on_error(
    arborist_client, mock_arborist_request, use_async, code
):
    """
    With ``raise_on_error=True``, ``revoke_user_policy`` raises an ``ArboristError``
    carrying Arborist's status code.
    """
    username = "johnsmith"
    mock_arborist_request(
        {f"/user/{username}/policy/test_policy": {"DELETE": (code, "error")}}
    )
    with pytest.raises(ArboristError) as e:
        if use_async:
            await arborist_client.revoke_user_policy(
                username, "test_policy", raise_on_error=True
            )
        else:
            arborist_client.revoke_user_policy(
                username, "test_policy", raise_on_error=True
            )
    assert e.value.code == code


async def test_grant_bulk_user_policy(
    arborist_client, mock_arborist_request, use_async
):
    username = "johnsmith"
    expires_at = int(
        datetime.datetime(
            year=2021,
            month=11,
            day=23,
            hour=9,
            minute=30,
            second=1,
            tzinfo=datetime.timezone.utc,
        ).timestamp()
    )
    print(expires_at)
    mock_post = mock_arborist_request(
        {f"/user/{username}/bulk/policy": {"POST": (204, None)}}
    )
    if use_async:
        assert (
            await arborist_client.grant_bulk_user_policy(
                username, ["test_policy 1", "test_policy 2"], expires_at=expires_at
            )
            == 204
        )
    else:
        assert (
            arborist_client.grant_bulk_user_policy(
                username, ["test_policy 1", "test_policy 2"], expires_at=expires_at
            )
            == 204
        )
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + f"/user/{username}/bulk/policy",
        data=None,
        json=[
            {"policy": "test_policy 1", "expires_at": "2021-11-23T09:30:01Z"},
            {"policy": "test_policy 2", "expires_at": "2021-11-23T09:30:01Z"},
        ],
        timeout=10,
    )


async def test_update_user(arborist_client, mock_arborist_request, use_async):
    username = "johnsmith"
    new_username = "janesmith"
    new_email = "janesmith@domain.tld"
    mock_post = mock_arborist_request({f"/user/{username}": {"PATCH": (204, None)}})
    if use_async:
        response = await arborist_client.update_user(
            username, new_username=new_username, new_email=new_email
        )
    else:
        response = arborist_client.update_user(
            username, new_username=new_username, new_email=new_email
        )
    assert response.code == 204
    mock_post.assert_called_with(
        "patch",
        arborist_client._base_url + f"/user/{username}",
        data=None,
        json={"name": new_username, "email": new_email},
        timeout=10,
    )


async def test_update_user_raises_error(
    arborist_client, mock_arborist_request, use_async
):
    username = "johnsmith"
    new_username = "janesmith"
    mock_post = mock_arborist_request({f"/user/{username}": {"PATCH": (500, None)}})
    with pytest.raises(ArboristError):
        if use_async:
            response = await arborist_client.update_user(
                username, new_username=new_username
            )
        else:
            response = arborist_client.update_user(username, new_username=new_username)


async def test_update_client_revoke_and_regrant(
    arborist_client, mock_arborist_request, use_async
):
    """
    When the client has policies that are not in the desired list, ``update_client``
    revokes all of the client's policies before re-granting the desired ones. The
    revoke endpoint replies 204 with an empty body, which must not be treated as an
    error (otherwise the policies are revoked but never re-granted).
    """
    client_id = "test-client-id"
    mock_request = mock_arborist_request(
        {
            f"/client/{client_id}": {
                "GET": (200, {"policies": ["policy_to_keep", "policy_to_remove"]})
            },
            f"/client/{client_id}/policy": {"DELETE": (204, None), "POST": (204, None)},
        }
    )
    if use_async:
        await arborist_client.update_client(client_id, ["policy_to_keep"])
    else:
        arborist_client.update_client(client_id, ["policy_to_keep"])
    mock_request.assert_any_call(
        "delete",
        arborist_client._base_url + f"/client/{client_id}/policy",
        timeout=10,
    )
    mock_request.assert_called_with(
        "post",
        arborist_client._base_url + f"/client/{client_id}/policy",
        data=None,
        json={"policy": "policy_to_keep"},
        timeout=10,
    )


async def test_get_client(arborist_client, mock_arborist_request, use_async):
    client_id = "test-client-id"
    client_json = {"clientID": client_id, "policies": ["test_policy"]}
    mock_get = mock_arborist_request(
        {f"/client/{client_id}": {"GET": (200, client_json)}}
    )
    if use_async:
        assert await arborist_client.get_client(client_id) == client_json
    else:
        assert arborist_client.get_client(client_id) == client_json
    mock_get.assert_called_with(
        "get",
        arborist_client._base_url + f"/client/{client_id}",
        params=None,
        follow_redirects=True,
        timeout=10,
    )


async def test_get_client_not_found(arborist_client, mock_arborist_request, use_async):
    """
    ``get_client`` returns None when the client does not exist in arborist.
    """
    client_id = "test-client-id"
    mock_arborist_request({})
    if use_async:
        assert await arborist_client.get_client(client_id) is None
    else:
        assert arborist_client.get_client(client_id) is None


async def test_grant_client_policy(arborist_client, mock_arborist_request, use_async):
    client_id = "test-client-id"
    mock_post = mock_arborist_request(
        {f"/client/{client_id}/policy": {"POST": (204, None)}}
    )
    if use_async:
        assert (
            await arborist_client.grant_client_policy(client_id, "test_policy") == 204
        )
    else:
        assert arborist_client.grant_client_policy(client_id, "test_policy") == 204
    mock_post.assert_called_with(
        "post",
        arborist_client._base_url + f"/client/{client_id}/policy",
        data=None,
        json={"policy": "test_policy"},
        timeout=10,
    )


async def test_grant_client_policy_error(
    arborist_client, mock_arborist_request, use_async
):
    """
    ``grant_client_policy`` raises an exception when the policy could not be granted.
    """
    client_id = "test-client-id"
    mock_arborist_request(
        {
            f"/client/{client_id}/policy": {
                "POST": (400, {"error": {"message": "no such policy", "code": 400}})
            }
        }
    )
    with pytest.raises(ArboristError):
        if use_async:
            await arborist_client.grant_client_policy(client_id, "test_policy")
        else:
            arborist_client.grant_client_policy(client_id, "test_policy")


async def test_auth_request_positive(arborist_client, mock_arborist_request, use_async):
    mock_arborist_request({"/auth/request": {"POST": (200, {"auth": True})}})
    if use_async:
        assert await arborist_client.auth_request(
            "", "fence", "file_upload", "/data_upload"
        )
    else:
        assert (
            arborist_client.auth_request("", "fence", "file_upload", "/data_upload")
            is True
        )


async def test_can_user_access_resources(
    arborist_client, mock_arborist_request, use_async
):
    with pytest.raises(AssertionError, match="Both 'username' and 'jwt' were provided"):
        await arborist_client.can_user_access_resources(
            username="test-user",
            jwt="abc",
            resources={"/a": {"service": "service1", "method": "read"}},
        )

    mock_arborist_request(
        {
            "/auth/mapping": {
                "POST": (
                    200,
                    {
                        "/a": [{"service": "service1", "method": "read"}],
                        "/c": [
                            {"service": "service2", "method": "read"},
                            {"service": "service1", "method": "write"},
                        ],
                        "/c/f": [{"service": "service1", "method": "read"}],
                        "/d": [
                            {"service": "service1", "method": "*"},
                            {"service": "service2", "method": "write"},
                        ],
                        "/e": [{"service": "*", "method": "*"}],
                    },
                )
            }
        }
    )

    res = arborist_client.can_user_access_resources(
        username="test-user",
        resources={
            "/a": {"service": "service1", "method": "read"},
            "/a/b": {"service": "service1", "method": "read"},
            "/c": {"service": "service1", "method": "read"},
            "/d": {"service": "service2", "method": "write"},
            "/d/g": {"service": "service2", "method": "*"},
            "/e": {"service": "*", "method": "write"},
        },
    )
    if use_async:
        res = await res

    assert res == {
        "/a": True,  # right service and method => True
        "/a/b": True,  # /a/b nested under /a which is accessible => True
        "/c": False,  # right service, wrong method and right method, wrong service => False
        "/d": True,  # one of the permissions is a matching service and method => True
        "/d/g": False,  # wrong method: user only has "write" access on service2, not "*" access
        "/e": True,  # matching service and method => True
    }


@pytest.mark.asyncio
async def test_request_timeout_raises_arborist_timeout(
    arborist_client, monkeypatch, timeout_client_cls, use_async
):
    """
    Test to ensure ArboristTimeoutError is raised when the httpx2 client times out
    """
    monkeypatch.setattr(arborist_client, "client_cls", timeout_client_cls)

    if use_async:
        with pytest.raises(ArboristTimeoutError):
            await arborist_client.get_resource("/a/b/c")
    else:
        with pytest.raises(ArboristTimeoutError):
            arborist_client.get_resource("/a/b/c")


@pytest.mark.asyncio
async def test_request_timeout_raises_arborist_timeout_preserve_exception(
    arborist_client, monkeypatch, timeout_client_cls, use_async
):
    """
    Test to ensure the root exception is preserved when timeout raises
    """
    monkeypatch.setattr(arborist_client, "client_cls", timeout_client_cls)

    try:
        await arborist_client.get_resource("/a/b/c")
    except ArboristTimeoutError as e:
        assert isinstance(e.__cause__, TimeoutException)
