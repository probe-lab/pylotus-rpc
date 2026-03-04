import json
from dataclasses import dataclass, asdict


@dataclass
class PowerEntry:
    power: int
    miner_id: int
    pub_key: str

    @staticmethod
    def from_dict(dct):
        return PowerEntry(
            power=int(dct.get("Power")),
            miner_id=dct.get("ID"),
            pub_key=dct.get("PubKey")
        )

    def __str__(self):
        return json.dumps(asdict(self), indent=4)