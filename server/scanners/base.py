from abc import ABC, abstractmethod
from server.scanners.models import ScanResult


class BaseScanner(ABC):
    @abstractmethod
    def scan(self, target: str) -> ScanResult:
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        ...
