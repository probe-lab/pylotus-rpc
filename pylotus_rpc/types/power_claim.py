from dataclasses import dataclass


@dataclass
class PowerClaim:
    """Represents a miner's power claim from the Filecoin power actor Claims HAMT."""

    miner_id: str
    raw_byte_power: int
    quality_adj_power: int
