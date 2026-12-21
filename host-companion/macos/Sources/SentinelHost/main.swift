import Foundation
import Virtualization

// Sentinel host companion — macOS native backend (Apple Silicon).
//
// STATUS: source-complete thin backend, NOT compiled/run in the Windows dev
// environment (no macOS SDK there). Verify API details against the SDK on a Mac
// (see README.md in this folder). The portable policy core it drives
// (ownership DB, stage-2 tracker, DMA mediator, USB quarantine) is
// src/Sentinel.Host.Core (C#, fully tested); this process owns the VM and
// hardware-facing integration on macOS.
//
// Layers:
//  1. VM ownership: creates/starts the ARM64 guest (VZVirtualMachine for stock
//     Virtualization.framework guests; the Aura hypervisor plugs in behind
//     GuestBackend for the real Windows/Aura stack).
//  2. Telemetry channel: a shared folder (VZDirectorySharingDevice) that the
//     Windows guest publishes report JSON into (atomic rename, same pattern as
//     Sentinel.Host.Core.SharedFileTransport) — consumed by a bundled
//     Sentinel.Host (dotnet, osx-arm64) monitor process.
//  3. EL2/SPTM hooks: stock Hypervisor.framework/VZ exposes NO stage-2
//     page-table intercept API. The Aura EL2 backend feeds PrivilegedOp events
//     (PT writes, faults, DMA accesses) into the same GuestBackend protocol;
//     with stock VZ the tracker is fed by host-side telemetry reconciliation
//     only. This file does not claim hardware stage-2 interception on stock macOS.
//  4. USB assignment: VZUSBDeviceManager (macOS 15+) is the stock-API path for
//     handing devices to the guest; the quarantine state machine (Host.Core)
//     decides allow/kill, this backend executes attach/detach. Integration
//     points are marked TODO(backend) where SDK verification is needed.

protocol GuestBackend {
    func start() throws
    func stop()
    var telemetryDirectory: URL { get }
}

final class VZGuestBackend: GuestBackend {
    let telemetryDirectory: URL
    let diskImage: URL
    private var vm: VZVirtualMachine?

    init(diskImage: URL, telemetryDirectory: URL) {
        self.diskImage = diskImage
        self.telemetryDirectory = telemetryDirectory
    }

    func start() throws {
        let config = VZVirtualMachineConfiguration()
        config.cpuCount = 4
        config.memorySizeInBytes = 8 * 1_024 * 1_024 * 1_024

        // UEFI boot: appropriate for Windows ARM64 media (Aura supplies its own
        // boot chain; this stock path boots a standard ARM64 UEFI guest image).
        config.bootLoader = VZUEFIBootLoader()

        let storage = VZDiskImageStorageDeviceAttachment(url: diskImage, readOnly: false)
        config.storageDevices = [VZVirtioBlockDeviceConfiguration(attachment: storage)]

        config.networkDevices = [
            VZNetworkDeviceConfiguration(attachment: VZNatNetworkDeviceAttachment())
        ]

        // Telemetry channel: host folder shared into the guest. The guest sensor
        // publishes Sentinel report JSON here atomically (temp file + rename);
        // Sentinel.Host (dotnet) consumes it as the authority.
        let shared = VZSharedDirectory(url: telemetryDirectory, readOnly: false)
        let virtioSharing = VZVirtioDirectorySharingDeviceConfiguration(
            sharedDirectories: ["sentinel-telemetry": shared]
        )
        let sharingConfig = VZDirectorySharingDeviceConfiguration()
        sharingConfig.sharingDevices = [virtioSharing]
        config.directorySharingDevices = [sharingConfig]

        try config.validate()
        vm = VZVirtualMachine(configuration: config)
        vm?.start { result in
            switch result {
            case .success:
                FileHandle.standardError.write(Data("[SentinelHost] guest started\n".utf8))
            case .failure(let error):
                FileHandle.standardError.write(Data("[SentinelHost] guest start failed: \(error)\n".utf8))
                exit(1)
            }
        }
    }

    func stop() {
        vm?.stop { _ in exit(0) }
    }
}

// MARK: - USB device assignment (quarantine execution point)
//
// The quarantine DECISION lives in Sentinel.Host.Core.UsbQuarantine. Execution
// here (stock macOS): enumerate via VZUSBDeviceManager on macOS 15+, attach only
// on Allow, detach on Kill ("simulate unplug" = detach + keep host assignment
// revoked so the guest never sees the device again until re-quarantined).
// TODO(backend): pin exact VZUSBDeviceManager signatures against the macOS 15 SDK
// on the build Mac; keep the decision logic out of this layer either way.

func listUSBDevicesStock() {
    if #available(macOS 15.0, *) {
        // VZUSBDeviceManager.shared.availableUSBDevices -- verify on SDK.
        FileHandle.standardError.write(Data("[SentinelHost] TODO(backend): enumerate VZUSBDeviceManager devices here\n".utf8))
    } else {
        FileHandle.standardError.write(Data("[SentinelHost] USB passthrough needs macOS 15+ (VZUSBDeviceManager); Aura backend handles assignment instead\n".utf8))
    }
}

// MARK: - main

let args = CommandLine.arguments
guard args.count >= 3 else {
    FileHandle.standardError.write(Data("usage: SentinelHost <windows-arm64-disk-image> <telemetry-shared-dir>\n".utf8))
    exit(2)
}
let backend = VZGuestBackend(
    diskImage: URL(fileURLWithPath: args[1]),
    telemetryDirectory: URL(fileURLWithPath: args[2], isDirectory: true)
)
listUSBDevicesStock()
try backend.start()
dispatchMain()
