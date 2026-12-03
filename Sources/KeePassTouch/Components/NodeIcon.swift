import SwiftUI
import KeePassCore

/// Standard (SF Symbol) or custom (PNG) KeePass icon.
struct NodeIcon: View {
    @Environment(DatabaseSession.self) private var session
    let iconID: Int
    let customIconID: UUID?
    var size: CGFloat = 28
    var tint: Color = .brandAccent

    var body: some View {
        Group {
            if let image = session.customIcon(customIconID) {
                Image(uiImage: image)
                    .resizable()
                    .interpolation(.high)
                    .scaledToFit()
            } else {
                Image(systemName: IconTable.symbol(for: iconID))
                    .resizable()
                    .scaledToFit()
                    .foregroundStyle(tint)
                    .padding(size * 0.08)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

extension NodeIcon {
    init(entry: Entry, size: CGFloat = 28) {
        self.init(iconID: entry.iconID, customIconID: entry.customIconID, size: size)
    }
    init(group: DBGroup, size: CGFloat = 28) {
        self.init(iconID: group.iconID, customIconID: group.customIconID, size: size, tint: .brandAccent)
    }
}

/// Grid of standard and custom icons.
struct IconPickerView: View {
    @Environment(DatabaseSession.self) private var session
    @Environment(\.dismiss) private var dismiss
    @Binding var iconID: Int
    @Binding var customIconID: UUID?

    private let columns = [GridItem(.adaptive(minimum: 52), spacing: 12)]

    var body: some View {
        NavigationStack {
            ScrollView {
                if !session.meta.customIcons.isEmpty {
                    sectionHeader("Custom icons")
                    LazyVGrid(columns: columns, spacing: 12) {
                        ForEach(session.meta.customIcons.keys.sorted(by: { $0.uuidString < $1.uuidString }), id: \.self) { id in
                            Button {
                                customIconID = id
                                dismiss()
                            } label: {
                                NodeIcon(iconID: iconID, customIconID: id, size: 32)
                                    .frame(width: 52, height: 52)
                                    .background(selectionBackground(customIconID == id))
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    .padding(.horizontal)
                }
                sectionHeader("Standard icons")
                LazyVGrid(columns: columns, spacing: 12) {
                    ForEach(0..<IconTable.count, id: \.self) { id in
                        Button {
                            iconID = id
                            customIconID = nil
                            dismiss()
                        } label: {
                            Image(systemName: IconTable.symbol(for: id))
                                .font(.title2)
                                .frame(width: 52, height: 52)
                                .background(selectionBackground(customIconID == nil && iconID == id))
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(Color.brandAccent)
                        .accessibilityLabel(IconTable.name(for: id))
                    }
                }
                .padding(.horizontal)
            }
            .navigationTitle("Icon")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Cancel") { dismiss() } }
            }
        }
    }

    private func sectionHeader(_ text: String) -> some View {
        Text(text).font(.headline).frame(maxWidth: .infinity, alignment: .leading).padding([.horizontal, .top])
    }

    private func selectionBackground(_ selected: Bool) -> some View {
        RoundedRectangle(cornerRadius: 10)
            .fill(selected ? Color.brandAccent.opacity(0.2) : Color(.secondarySystemBackground))
    }
}
