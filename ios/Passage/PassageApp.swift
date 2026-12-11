import SwiftUI

@main
struct PassageApp: App {
    @StateObject private var model = PassageModel()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            ContentView(model: model)
                .onChange(of: phase) { model.active($0 == .active) }
                .onAppear { model.active(phase == .active) }
        }
    }
}

struct ContentView: View {
    @ObservedObject var model: PassageModel

    var body: some View {
        NavigationView {
            Form {
                Section(localized("link_label")) {
                    LinkField(text: $model.link)
                        .textInputAutocapitalization(.never)
                        .disableAutocorrection(true)
                        .keyboardType(.URL)
                        .privacySensitive()
                    Button(localized("add_routes")) { Task { await model.prepareImport() } }
                }
                Section {
                    Button(localized(model.running ? "action_stop" : "action_start")) {
                        Task { await model.toggle() }
                    }
                    Picker(localized("route_label"), selection: Binding(get: { model.settings.mode }, set: { mode in
                        Task { await model.setMode(mode) }
                    })) {
                        Text(localized("mode_auto")).tag("auto")
                        ForEach(model.routes.filter { !$0.off && $0.supported }) { r in Text(r.summary).tag(r.mode) }
                        Text(localized("mode_off")).tag("off")
                    }
                    Text(localized("route_hint")).font(.caption).foregroundStyle(.secondary)
                }
                Section(localized("status_label")) {
                    Text(model.status?.summary ?? localized("proxy_not_running"))
                    Button(localized("test_network")) { Task { await model.diagnose() } }
                        .disabled(!model.running)
                    if model.busy { ProgressView() }
                }
                Section(localized("saved_routes_label")) {
                    if model.routes.isEmpty { Text(localized("none")) }
                    ForEach(model.routes) { Text($0.summary).font(.system(.body, design: .monospaced)) }
                }
                Section(localized("access_label")) {
                    AccessRow(localized("proxy_host"), "127.0.0.1")
                    AccessRow(localized("proxy_port"), String(model.settings.port))
                    AccessRow(localized("proxy_user"), model.settings.user)
                    AccessRow(localized("proxy_pass"), model.settings.pass)
                        .privacySensitive()
                }.textSelection(.enabled)
            }
            .navigationTitle("Passage")
            .disabled(model.busy)
            .alert(localized("import_title"), isPresented: Binding(get: { model.preview != nil }, set: { if !$0 { model.preview = nil } })) {
                Button(localized("save")) { Task { await model.confirmImport() } }
                Button(localized("cancel"), role: .cancel) {}
            } message: { Text(model.importMessage) }
            .alert(localized("status_label"), isPresented: Binding(get: { model.error != nil }, set: { if !$0 { model.error = nil } })) {
                Button("OK", role: .cancel) {}
            } message: { Text(model.error ?? "") }
            .sheet(isPresented: Binding(get: { model.diagnosis != nil }, set: { if !$0 { model.diagnosis = nil } })) {
                NavigationView {
                    ScrollView([.horizontal, .vertical]) {
                        Text(model.diagnosis ?? "").font(.system(.caption, design: .monospaced)).padding().textSelection(.enabled)
                    }
                    .navigationTitle(localized("test_network"))
                    .toolbar { Button("OK") { model.diagnosis = nil } }
                }
                .navigationViewStyle(.stack)
            }
        }
        .navigationViewStyle(.stack)
    }
}

private struct LinkField: View {
    @Binding var text: String

    var body: some View {
        if #available(iOS 16.0, *) {
            TextField(localized("link_hint"), text: $text, axis: .vertical)
        } else {
            TextField(localized("link_hint"), text: $text)
        }
    }
}

private struct AccessRow: View {
    let label: String
    let value: String

    init(_ label: String, _ value: String) {
        self.label = label
        self.value = value
    }

    var body: some View {
        HStack {
            Text(label)
            Spacer()
            Text(value).foregroundColor(.secondary)
        }
    }
}
