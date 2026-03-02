#!/usr/bin/env python3
"""
Tracker Detector — утилита для обнаружения BLE-трекеров (AirTag, SmartTag, Tile и др.)
Сканирует Bluetooth Low Energy устройства, определяет тип, оценивает расстояние,
и выявляет подозрительные устройства, которые постоянно рядом.
"""

import asyncio
import argparse
import signal
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from bleak import BleakScanner
from bleak.backends.device import BLEDevice
from bleak.backends.scanner import AdvertisementData

# ─── Известные сигнатуры трекеров ───

APPLE_COMPANY_ID = 0x004C
SAMSUNG_COMPANY_ID = 0x0075
TILE_SERVICE_UUIDS = {"0000feed-0000-1000-8000-00805f9b34fb", "0000feec-0000-1000-8000-00805f9b34fb"}
CHIPOLO_SERVICE_UUIDS = {"0000fe33-0000-1000-8000-00805f9b34fb"}

# Apple Find My Network message types
APPLE_FINDMY_TYPE = 0x12      # Find My (AirTag, AirPods и др.)
APPLE_NEARBY_TYPE = 0x10      # Nearby action
APPLE_FINDMY_TYPES = {0x12, 0x07, 0x05}

TRACKER_NAMES_LOWER = [
    "airtag", "smarttag", "tile", "chipolo", "nut", "tracki",
    "pebblebee", "cube", "orbit", "ping", "finder", "tag"
]


@dataclass
class TrackedDevice:
    address: str
    name: str
    tracker_type: str
    first_seen: datetime
    last_seen: datetime
    rssi_history: list = field(default_factory=list)
    seen_count: int = 0
    flagged: bool = False
    details: str = ""

    @property
    def avg_rssi(self) -> float:
        if not self.rssi_history:
            return -100
        recent = self.rssi_history[-10:]
        return sum(recent) / len(recent)

    @property
    def estimated_distance_m(self) -> float:
        """Грубая оценка расстояния по RSSI (модель log-distance)."""
        rssi = self.avg_rssi
        tx_power = -59  # типичный для BLE трекеров на 1м
        if rssi == 0:
            return -1
        ratio = (tx_power - rssi) / (10 * 2.0)
        return round(10 ** ratio, 1)

    @property
    def duration(self) -> timedelta:
        return self.last_seen - self.first_seen

    @property
    def threat_score(self) -> int:
        """0-100: насколько устройство подозрительно."""
        score = 0
        # Тип трекера
        if self.tracker_type in ("AirTag", "Find My Tracker"):
            score += 40
        elif self.tracker_type in ("SmartTag", "Tile", "Chipolo"):
            score += 35
        elif self.tracker_type == "Unknown BLE":
            score += 5
        # Длительность присутствия
        mins = self.duration.total_seconds() / 60
        if mins > 30:
            score += 25
        elif mins > 10:
            score += 15
        elif mins > 3:
            score += 5
        # Частота обнаружений
        if self.seen_count > 50:
            score += 15
        elif self.seen_count > 20:
            score += 10
        # Близость
        if self.avg_rssi > -50:
            score += 15
        elif self.avg_rssi > -65:
            score += 10
        # Без имени = подозрительнее
        if not self.name or self.name == "Unknown":
            score += 5
        return min(score, 100)


class TrackerDetector:
    def __init__(self, scan_duration: float = 5.0, alert_threshold: int = 50):
        self.scan_duration = scan_duration
        self.alert_threshold = alert_threshold
        self.devices: dict[str, TrackedDevice] = {}
        self.scan_count = 0
        self.start_time = datetime.now()
        self._running = True

    def identify_tracker(self, device: BLEDevice, adv: AdvertisementData) -> tuple[str, str]:
        """Определяет тип трекера по данным BLE-рекламы."""
        name = adv.local_name or device.name or ""
        details = ""

        # 1. Проверка по имени
        name_lower = name.lower() if name else ""
        for tracker_name in TRACKER_NAMES_LOWER:
            if tracker_name in name_lower:
                return f"Named: {name}", ""

        # 2. Apple manufacturer data
        if APPLE_COMPANY_ID in adv.manufacturer_data:
            data = adv.manufacturer_data[APPLE_COMPANY_ID]
            if len(data) >= 2:
                msg_type = data[0]
                if msg_type in APPLE_FINDMY_TYPES:
                    # Длина данных помогает отличить AirTag от AirPods
                    if len(data) >= 25:
                        status_byte = data[2] if len(data) > 2 else 0
                        details = f"status=0x{status_byte:02x}, payload={len(data)}B"
                        return "AirTag", details
                    else:
                        details = f"type=0x{msg_type:02x}, payload={len(data)}B"
                        return "Find My Tracker", details
                elif msg_type == APPLE_NEARBY_TYPE:
                    return "Apple Nearby", f"type=0x{msg_type:02x}"
                else:
                    # Другие Apple устройства (iPhone, AirPods, MacBook) — не трекеры
                    return "", ""

        # 3. Samsung SmartTag
        if SAMSUNG_COMPANY_ID in adv.manufacturer_data:
            data = adv.manufacturer_data[SAMSUNG_COMPANY_ID]
            details = f"payload={len(data)}B"
            return "SmartTag", details

        # 4. Tile
        service_uuids = set(adv.service_uuids or [])
        if service_uuids & TILE_SERVICE_UUIDS:
            return "Tile", ""

        # 5. Chipolo
        if service_uuids & CHIPOLO_SERVICE_UUIDS:
            return "Chipolo", ""

        # 6. Неизвестное устройство без имени с сильным сигналом
        if (adv.rssi and adv.rssi > -65) and not name:
            mfr_ids = list(adv.manufacturer_data.keys())
            details = f"mfr={[hex(x) for x in mfr_ids]}" if mfr_ids else ""
            return "Unknown BLE", details

        return "", ""

    def detection_callback(self, device: BLEDevice, adv: AdvertisementData):
        """Коллбэк при обнаружении BLE устройства."""
        tracker_type, details = self.identify_tracker(device, adv)
        if not tracker_type:
            return

        now = datetime.now()
        addr = device.address

        if addr in self.devices:
            d = self.devices[addr]
            d.last_seen = now
            d.seen_count += 1
            if adv.rssi:
                d.rssi_history.append(adv.rssi)
            if details:
                d.details = details
        else:
            name = adv.local_name or device.name or "Unknown"
            self.devices[addr] = TrackedDevice(
                address=addr,
                name=name,
                tracker_type=tracker_type,
                first_seen=now,
                last_seen=now,
                rssi_history=[adv.rssi] if adv.rssi else [],
                seen_count=1,
                details=details,
            )

    def print_status(self):
        """Выводит текущий статус сканирования."""
        # Очищаем экран
        print("\033[2J\033[H", end="")

        elapsed = datetime.now() - self.start_time
        mins = int(elapsed.total_seconds() // 60)
        secs = int(elapsed.total_seconds() % 60)

        print("=" * 78)
        print("  TRACKER DETECTOR — Обнаружение BLE-трекеров")
        print("=" * 78)
        print(f"  Время работы: {mins:02d}:{secs:02d}  |  "
              f"Сканирований: {self.scan_count}  |  "
              f"Найдено устройств: {len(self.devices)}")
        print(f"  Порог тревоги: {self.alert_threshold}/100  |  "
              f"Ctrl+C для выхода")
        print("=" * 78)

        if not self.devices:
            print("\n  Сканирование... Пока трекеров не обнаружено.\n")
            print("  Совет: подождите 2-3 минуты для надёжного результата.")
            print("  Пройдитесь по комнате/машине — трекер может быть спрятан.\n")
            return

        # Сортируем по threat_score
        sorted_devices = sorted(self.devices.values(), key=lambda d: d.threat_score, reverse=True)

        # Заголовок таблицы
        print(f"\n  {'Тип':<18} {'RSSI':>5} {'Расст.':>7} {'Видим':>6} {'Время':>8} {'Угроза':>7}  Адрес")
        print("  " + "─" * 74)

        for d in sorted_devices:
            score = d.threat_score
            dist = d.estimated_distance_m
            dist_str = f"~{dist}м" if dist > 0 else "?"
            dur = d.duration
            dur_str = f"{int(dur.total_seconds()//60)}м{int(dur.total_seconds()%60):02d}с"

            # Индикатор угрозы
            if score >= 70:
                indicator = "🔴"
                color = "\033[91m"  # красный
            elif score >= 40:
                indicator = "🟡"
                color = "\033[93m"  # жёлтый
            else:
                indicator = "🟢"
                color = "\033[92m"  # зелёный
            reset = "\033[0m"

            line = (f"  {color}{d.tracker_type:<18} {d.avg_rssi:>5.0f} {dist_str:>7} "
                    f"{d.seen_count:>6} {dur_str:>8} {indicator}{score:>4}/100{reset}  {d.address}")
            print(line)

            # Дополнительная информация для опасных
            if score >= self.alert_threshold:
                if d.name and d.name != "Unknown":
                    print(f"  {color}  └─ Имя: {d.name}{reset}")
                if d.details:
                    print(f"  {color}  └─ Детали: {d.details}{reset}")

        # Предупреждения
        dangerous = [d for d in sorted_devices if d.threat_score >= self.alert_threshold]
        if dangerous:
            print(f"\n  ⚠️  ВНИМАНИЕ: {len(dangerous)} подозрительных устройств!")
            print("  Рекомендации:")
            print("  • Осмотрите сумку, карманы, автомобиль")
            print("  • Пройдитесь в другое место и проверьте, следует ли устройство за вами")
            print("  • Если AirTag — поднесите iPhone для считывания серийного номера")
        else:
            print(f"\n  ✅ Подозрительных устройств пока не обнаружено")
            print(f"  Продолжайте сканирование 5-10 минут для надёжного результата")

        print()

    async def run(self):
        """Основной цикл сканирования."""
        print("Запуск сканирования BLE устройств...")
        print("macOS может запросить разрешение на Bluetooth — разрешите.\n")

        while self._running:
            try:
                scanner = BleakScanner(detection_callback=self.detection_callback)
                await scanner.start()
                await asyncio.sleep(self.scan_duration)
                await scanner.stop()
                self.scan_count += 1
                self.print_status()
            except Exception as e:
                print(f"\n  Ошибка сканирования: {e}")
                print("  Проверьте:")
                print("  • Bluetooth включён (Системные настройки → Bluetooth)")
                print("  • Терминал имеет разрешение на Bluetooth")
                print("    (Системные настройки → Конфиденциальность → Bluetooth → Terminal)")
                await asyncio.sleep(3)

    def stop(self):
        self._running = False

    def print_summary(self):
        """Итоговый отчёт при выходе."""
        print("\n" + "=" * 78)
        print("  ИТОГОВЫЙ ОТЧЁТ")
        print("=" * 78)

        elapsed = datetime.now() - self.start_time
        print(f"  Время сканирования: {int(elapsed.total_seconds()//60)}м {int(elapsed.total_seconds()%60)}с")
        print(f"  Всего обнаружено устройств: {len(self.devices)}")

        if not self.devices:
            print("\n  Трекеры не обнаружены.\n")
            return

        dangerous = sorted(
            [d for d in self.devices.values() if d.threat_score >= self.alert_threshold],
            key=lambda d: d.threat_score, reverse=True
        )

        if dangerous:
            print(f"\n  ⚠️  ПОДОЗРИТЕЛЬНЫЕ УСТРОЙСТВА ({len(dangerous)}):\n")
            for d in dangerous:
                print(f"  🔴 {d.tracker_type} — {d.address}")
                print(f"     Имя: {d.name}")
                print(f"     Угроза: {d.threat_score}/100")
                print(f"     Расстояние: ~{d.estimated_distance_m}м")
                print(f"     Рядом: {int(d.duration.total_seconds()//60)}м {int(d.duration.total_seconds()%60)}с")
                print(f"     Обнаружений: {d.seen_count}")
                if d.details:
                    print(f"     Детали: {d.details}")
                print()

            print("  РЕКОМЕНДАЦИИ:")
            print("  1. Осмотрите вещи и автомобиль физически")
            print("  2. Смените локацию и проверьте, следуют ли устройства")
            print("  3. AirTag: поднесите iPhone (NFC) для серийного номера")
            print("  4. Извлеките батарейку из найденного трекера")
            print("  5. Обратитесь в полицию при подтверждении слежки")
        else:
            print("\n  ✅ Подозрительных трекеров не обнаружено.")
            print("  Для надёжности повторите сканирование в другом месте.\n")


def main():
    parser = argparse.ArgumentParser(
        description="Обнаружение BLE-трекеров (AirTag, SmartTag, Tile и др.)"
    )
    parser.add_argument(
        "-i", "--interval", type=float, default=5.0,
        help="Интервал сканирования в секундах (по умолчанию: 5)"
    )
    parser.add_argument(
        "-t", "--threshold", type=int, default=40,
        help="Порог тревоги 0-100 (по умолчанию: 40)"
    )
    args = parser.parse_args()

    detector = TrackerDetector(
        scan_duration=args.interval,
        alert_threshold=args.threshold,
    )

    def handle_signal(sig, frame):
        detector.stop()

    signal.signal(signal.SIGINT, handle_signal)

    try:
        asyncio.run(detector.run())
    except (KeyboardInterrupt, SystemExit):
        pass
    finally:
        detector.print_summary()


if __name__ == "__main__":
    main()
