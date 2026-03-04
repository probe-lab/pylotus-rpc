from ..http_json_rpc_connector import HttpJsonRpcConnector
from ..types.gpbft import PowerEntry


def _make_payload(method: str, params: list):
    """
    Internal utility method to generate a JSON-RPC payload for a given method and parameters.
    """
    if params:
        payload = {
            "jsonrpc": "2.0",
            "method": method,
            "params": params
        }
    else:
        payload = {
            "jsonrpc": "2.0",
            "method": method
        }

    return payload


def _get_power_table_by_instance(connector: HttpJsonRpcConnector, instance: int) -> list[PowerEntry]:
    payload = _make_payload("Filecoin.F3GetPowerTableByInstance", [instance])
    response = connector.execute(payload)

    power_entries: list[PowerEntry] = []
    for power_entry in response['result']:
        power_entries.append(PowerEntry.from_dict(power_entry))

    return power_entries