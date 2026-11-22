import asyncio
import os

from ezoidc.api.v1.client import EzoidcClient


async def token():
    return os.environ["EZOIDC_TOKEN"]


async def main():
    client = EzoidcClient(base_url="http://ezoidc:3501", token=token)

    metadata = await client.metadata()
    assert metadata.ezoidc is True
    assert metadata.api_version == "1.0"

    variables = await client.variables()
    assert sorted(variables.names()) == ["exported", "plain"]
    assert {variable.name: variable.string for variable in variables.variables} == {
        "exported": "exported-value",
        "plain": "value",
    }
    assert variables.environ() == {"EXPORTED_VALUE": "exported-value"}


asyncio.run(main())
