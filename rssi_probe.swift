import Foundation
import CoreBluetooth

final class RssiProbe: NSObject, CBCentralManagerDelegate, CBPeripheralDelegate {
    private var central: CBCentralManager!
    private var band: CBPeripheral?
    private var pollTimer: Timer?
    private var startTime: Date?
    private let duration: TimeInterval
    private var samples: [[String: Any]] = []
    private var pendingRead = false

    init(duration: TimeInterval) {
        self.duration = duration
        super.init()
        central = CBCentralManager(delegate: self, queue: .main)
    }

    func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central.state == .poweredOn else {
            print("Bluetooth state: \(central.state.rawValue)")
            fflush(stdout)
            return
        }
        print("Scanning for Google Fitbit Air...")
        fflush(stdout)
        central.scanForPeripherals(withServices: nil, options: [CBCentralManagerScanOptionAllowDuplicatesKey: false])
    }

    func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral,
                        advertisementData: [String: Any], rssi RSSI: NSNumber) {
        let name = (advertisementData[CBAdvertisementDataLocalNameKey] as? String) ?? peripheral.name ?? ""
        guard name == "Google Fitbit Air" else { return }
        central.stopScan()
        band = peripheral
        peripheral.delegate = self
        print("Found \(name) (adv RSSI=\(RSSI) dBm), connecting...")
        fflush(stdout)
        central.connect(peripheral, options: nil)
    }

    func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        print("Connected! Sampling readRSSI() at ~20 Hz for \(Int(duration))s — MOVE HAND CLOSE / AWAY / WAVE NOW!")
        fflush(stdout)
        startTime = Date()
        pollTimer = Timer.scheduledTimer(withTimeInterval: 0.05, repeats: true) { [weak self] _ in
            guard let self, let start = self.startTime else { return }
            let dt = Date().timeIntervalSince(start)
            if dt >= self.duration {
                self.finish()
                return
            }
            if !self.pendingRead {
                self.pendingRead = true
                self.band?.readRSSI()
            }
        }
    }

    func peripheral(_ peripheral: CBPeripheral, didReadRSSI RSSI: NSNumber, error: Error?) {
        pendingRead = false
        guard error == nil, let start = startTime else { return }
        let dt = Date().timeIntervalSince(start)
        let val = RSSI.intValue
        samples.append(["t": (dt * 1000).rounded() / 1000.0, "rssi": val])
        let clamped = max(-90, min(-20, val))
        let barLen = Int(Double(clamped + 90) / 70.0 * 35.0)
        let bar = String(repeating: "#", count: max(0, barLen))
        print(String(format: "[%5.2fs] %4d dBm | %@", dt, val, bar))
        fflush(stdout)
    }

    func centralManager(_ central: CBCentralManager, didDisconnectPeripheral peripheral: CBPeripheral, error: Error?) {
        print("Disconnected: \(error?.localizedDescription ?? "clean")")
        finish()
    }

    private func finish() {
        pollTimer?.invalidate()
        pollTimer = nil
        if let band { central.cancelPeripheralConnection(band) }
        let out: [String: Any] = [
            "duration_s": duration,
            "sample_count": samples.count,
            "samples": samples
        ]
        if let data = try? JSONSerialization.data(withJSONObject: out, options: [.prettyPrinted]) {
            try? data.write(to: URL(fileURLWithPath: "rssi_capture.json"))
        }
        let vals = samples.compactMap { $0["rssi"] as? Int }
        if !vals.isEmpty {
            let mn = vals.min()!
            let mx = vals.max()!
            let hz = Double(vals.count) / max(0.1, duration)
            print(String(format: "\nDone! %d samples (%.1f Hz), range %d..%d dBm (span %d dB). Saved rssi_capture.json", vals.count, hz, mn, mx, mx - mn))
        } else {
            print("\nDone! 0 samples captured.")
        }
        fflush(stdout)
        exit(0)
    }
}

let dur = CommandLine.arguments.count > 1 ? (Double(CommandLine.arguments[1]) ?? 20.0) : 20.0
let probe = RssiProbe(duration: dur)
RunLoop.main.run()
