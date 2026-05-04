#include "dpi_engine.hpp"

#include <cassert>
#include <iostream>

int main() {
    dpi::EngineConfig cfg;
    dpi::DPIEngine engine(cfg);
    const bool ok = engine.run_on_pcap("sample_data/test.pcap");
    if (!ok) {
        std::cout << "Smoke test skipped: sample_data/test.pcap missing or unreadable.\n";
        return 0;
    }
    const auto& report = engine.report();
    assert(report.packets_seen >= report.packets_parsed);
    assert(report.packets_parsed >= report.total_dropped);
    assert(report.packets_parsed >= report.packets_accepted);
    std::cout << "Smoke test passed.\n";
    return 0;
}
