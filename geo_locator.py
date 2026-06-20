import requests
import time
from typing import Dict, Optional
from dataclasses import dataclass


@dataclass
class GeoLocation:
    ip: str
    country: str = ""
    city: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    isp: str = ""


class GeoLocator:
    def __init__(self):
        self._cache: Dict[str, GeoLocation] = {}
        self._last_request_time = 0.0
        self._request_interval = 1.0

    def lookup(self, ip: str) -> GeoLocation:
        if not ip or ip == "":
            return GeoLocation(ip=ip)

        if ip in self._cache:
            return self._cache[ip]

        if "," in ip:
            first_ip = ip.split(",")[0].strip()
            result = self._lookup_single(first_ip)
            self._cache[ip] = result
            return result

        result = self._lookup_single(ip)
        self._cache[ip] = result
        return result

    def _lookup_single(self, ip: str) -> GeoLocation:
        if self._is_private_ip(ip):
            return GeoLocation(
                ip=ip,
                country="Private Network",
                city="Local",
                latitude=0.0,
                longitude=0.0,
                isp="Local Network",
            )

        wait_time = self._request_interval - (time.time() - self._last_request_time)
        if wait_time > 0:
            time.sleep(wait_time)

        self._last_request_time = time.time()

        try:
            response = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
            if response.status_code == 200:
                data = response.json()
                if data.get("status") == "success":
                    return GeoLocation(
                        ip=ip,
                        country=data.get("country", ""),
                        city=data.get("city", ""),
                        latitude=data.get("lat", 0.0),
                        longitude=data.get("lon", 0.0),
                        isp=data.get("isp", ""),
                    )
        except Exception as e:
            pass

        try:
            response = requests.get(f"https://ipinfo.io/{ip}/json", timeout=5)
            if response.status_code == 200:
                data = response.json()
                loc = data.get("loc", "0,0").split(",")
                lat = float(loc[0]) if len(loc) > 0 else 0.0
                lon = float(loc[1]) if len(loc) > 1 else 0.0
                return GeoLocation(
                    ip=ip,
                    country=data.get("country", ""),
                    city=data.get("city", ""),
                    latitude=lat,
                    longitude=lon,
                    isp=data.get("org", ""),
                )
        except Exception as e:
            pass

        return GeoLocation(ip=ip)

    def _is_private_ip(self, ip: str) -> bool:
        try:
            parts = list(map(int, ip.split(".")))
            if len(parts) != 4:
                return False
            if parts[0] == 10:
                return True
            if parts[0] == 172 and 16 <= parts[1] <= 31:
                return True
            if parts[0] == 192 and parts[1] == 168:
                return True
            if parts[0] == 127:
                return True
        except Exception:
            pass
        return False

    def enrich_alerts(self, alerts):
        for alert in alerts:
            if alert.source_ip:
                geo = self.lookup(alert.source_ip)
                alert.country = geo.country
                alert.city = geo.city
                alert.latitude = geo.latitude
                alert.longitude = geo.longitude
        return alerts
