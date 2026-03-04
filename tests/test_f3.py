import pytest
from pylotus_rpc.http_json_rpc_connector import HttpJsonRpcConnector
from pylotus_rpc.methods.f3 import _get_power_table_by_instance


@pytest.fixture
def setup_connector():
    host = "https://filfox.info/rpc/v0"
    return HttpJsonRpcConnector(host=host)

@pytest.fixture
def setup_connector_v1():
    host = "https://filfox.info/rpc/v1"
    return HttpJsonRpcConnector(host=host)

@pytest.mark.integration
def test_get_power_table_by_instance(setup_connector):
    result = _get_power_table_by_instance(setup_connector, 463184)
    assert result is not None
