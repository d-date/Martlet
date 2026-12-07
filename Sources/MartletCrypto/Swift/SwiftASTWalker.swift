import MartletCatalogers
import MartletModel
import SwiftSyntax

// MARK: - Internal raw finding (before provider resolution)

struct RawFinding {
    let spec: AlgorithmSpec
    let functions: Set<CryptoFunction>
    /// Rule's module requirement; intersected with file's imports to pick providers.
    let ruleModules: Set<String>
    let occurrence: CryptoOccurrence
}

// MARK: - Walker

final class SwiftASTWalker {
    private let filePath: RelativePath
    private var importedModules: Set<String> = ["Swift"]  // stdlib always present
    private var rawFindings: [RawFinding] = []
    private let converter: SourceLocationConverter

    init(path: RelativePath, source: String, tree: SourceFileSyntax) {
        self.filePath = path
        self.converter = SourceLocationConverter(fileName: path.string, tree: tree)
        // Phase 1: collect imports
        let importCollector = ImportCollector()
        importCollector.walk(tree)
        importedModules.formUnion(importCollector.modules)
        // Phase 2: collect usages
        let usageVisitor = UsageVisitor(
            filePath: path,
            importedModules: importedModules,
            converter: converter
        )
        usageVisitor.walk(tree)
        rawFindings = usageVisitor.rawFindings
    }

    func buildDetection() -> CryptoDetection {
        var assets: [CryptoAsset] = []
        for f in rawFindings {
            let activeModules = f.ruleModules.intersection(importedModules)
            let providers = activeModules.compactMap { swiftProvider(for: $0) }
            guard !providers.isEmpty else { continue }
            let asset = f.spec.asset(f.functions, at: f.occurrence,
                                     provider: providers.first)
            if providers.count > 1 {
                // Multiple providers: create one asset per additional provider, merge at inventory level.
                var base = asset
                for extra in providers.dropFirst() {
                    base.providers.insert(extra)
                }
                assets.append(base)
            } else {
                assets.append(asset)
            }
        }
        return CryptoDetection(assets: assets)
    }
}

// MARK: - Import collector (phase 1)

private final class ImportCollector: SyntaxVisitor {
    var modules: Set<String> = []

    init() { super.init(viewMode: .sourceAccurate) }

    override func visit(_ node: ImportDeclSyntax) -> SyntaxVisitorContinueKind {
        // `import CryptoKit` → path.first = "CryptoKit"
        // `import Security.SecKey` → path.first = "Security"
        if let first = node.path.first {
            modules.insert(first.name.text)
        }
        return .visitChildren
    }

    override func visit(_ node: IfConfigClauseSyntax) -> SyntaxVisitorContinueKind {
        // Collect `canImport(ModuleName)` even from conditions we don't evaluate.
        if let condition = node.condition {
            collectCanImport(condition)
        }
        return .visitChildren
    }

    private func collectCanImport(_ expr: ExprSyntax) {
        if let call = expr.as(FunctionCallExprSyntax.self),
           let name = call.calledExpression.as(DeclReferenceExprSyntax.self),
           name.baseName.text == "canImport",
           let first = call.arguments.first?.expression.as(DeclReferenceExprSyntax.self) {
            modules.insert(first.baseName.text)
            return
        }
        // Recurse into binary operations like `canImport(A) && canImport(B)`.
        if let inf = expr.as(InfixOperatorExprSyntax.self) {
            collectCanImport(inf.leftOperand)
            collectCanImport(inf.rightOperand)
        }
    }
}

// MARK: - Usage visitor (phase 2)

private final class UsageVisitor: SyntaxVisitor {
    let filePath: RelativePath
    let importedModules: Set<String>
    let converter: SourceLocationConverter
    var rawFindings: [RawFinding] = []

    init(filePath: RelativePath, importedModules: Set<String>, converter: SourceLocationConverter) {
        self.filePath = filePath
        self.importedModules = importedModules
        self.converter = converter
        super.init(viewMode: .sourceAccurate)
    }

    // ── Expression visiting ────────────────────────────────────────────────────────────

    override func visit(_ node: FunctionCallExprSyntax) -> SyntaxVisitorContinueKind {
        let (parts, genericArg) = flattenExprChain(node.calledExpression)

        if !parts.isEmpty, let (rule, terminal) = matchRule(parts: parts, importedModules: importedModules) {
            var functions = terminal.flatMap { rule.functions[$0] } ?? rule.defaultFunctions
            var spec = rule.makeSpec(genericArg)

            // For HPKE calls, refine the ciphersuite from a ciphersuite argument if present.
            if rule.path.first == "HPKE" {
                for arg in node.arguments {
                    let (argParts, _) = flattenExprChain(arg.expression)
                    if let last = argParts.last, let csSpec = hpkeCiphersuites[last] {
                        spec = csSpec
                        if functions.isEmpty { functions = [.encrypt, .decrypt] }
                        break
                    }
                }
            }

            let symbol = parts.joined(separator: ".")
            emit(spec: spec, functions: functions, ruleModules: rule.modules, symbol: symbol, node: node)
        }

        // Special handling for Security / CommonCrypto bare-C APIs.
        if let name = parts.first, parts.count == 1 {
            handleSpecialCall(name: name, args: node.arguments, node: node)
        }
        return .visitChildren
    }

    /// `padding: .PSS` and the like in a call such as `key.signature(for:padding:)`.
    override func visit(_ node: MemberAccessExprSyntax) -> SyntaxVisitorContinueKind {
        guard node.base == nil,
              !importedModules.isDisjoint(with: SwiftModules.extrasOnly),
              let argument = node.parent?.as(LabeledExprSyntax.self), argument.label?.text == "padding",
              let call = argument.parent?.parent?.as(FunctionCallExprSyntax.self),
              let method = flattenExprChain(call.calledExpression).parts.last,
              let spec = rsaPaddings[method]?[node.declName.baseName.text],
              let function = rsaPaddingFunctions[method]
        else { return .visitChildren }
        emit(spec: spec, functions: [function], ruleModules: SwiftModules.extrasOnly,
             symbol: "\(method)(padding: .\(node.declName.baseName.text))", node: node)
        return .visitChildren
    }

    // Type annotations: visit outermost type node only.

    override func visit(_ node: IdentifierTypeSyntax) -> SyntaxVisitorContinueKind {
        guard !parentIsTypeNode(Syntax(node)) else { return .visitChildren }
        let (parts, genericArg) = flattenTypeChain(TypeSyntax(node))
        emitIfMatched(parts: parts, genericArg: genericArg, node: node)
        return .visitChildren
    }

    override func visit(_ node: MemberTypeSyntax) -> SyntaxVisitorContinueKind {
        guard !parentIsTypeNode(Syntax(node)) else { return .visitChildren }
        let (parts, genericArg) = flattenTypeChain(TypeSyntax(node))
        emitIfMatched(parts: parts, genericArg: genericArg, node: node)
        return .visitChildren
    }

    // Bare identifier references for CC hash functions and similar.
    override func visit(_ node: DeclReferenceExprSyntax) -> SyntaxVisitorContinueKind {
        // Skip if already covered by a parent FunctionCallExprSyntax.
        if node.parent?.is(FunctionCallExprSyntax.self) == true { return .visitChildren }
        let name = node.baseName.text
        // CC hash functions called without arguments (CC_SHA256(data, len, digest) is visited
        // as a FunctionCallExpr, but guard here for bare references like `CC_SHA256`).
        if importedModules.contains("CommonCrypto"), let spec = ccHashFunctionMap[name] {
            emit(spec: spec, functions: [.digest], ruleModules: ["CommonCrypto"], node: node)
        }
        return .visitChildren
    }

    // ── Helpers ───────────────────────────────────────────────────────────────────────

    private func emitIfMatched(parts: [String], genericArg: String?, node: some SyntaxProtocol) {
        guard !parts.isEmpty else { return }
        guard let (rule, terminal) = matchRule(parts: parts, importedModules: importedModules) else { return }
        let functions = terminal.flatMap { rule.functions[$0] } ?? rule.defaultFunctions
        let spec = rule.makeSpec(genericArg)
        let symbol = parts.joined(separator: ".")
        emit(spec: spec, functions: functions, ruleModules: rule.modules, symbol: symbol, node: node)
    }

    private func emit(
        spec: AlgorithmSpec, functions: Set<CryptoFunction>, ruleModules: Set<String>,
        symbol: String? = nil, node: some SyntaxProtocol
    ) {
        let loc = node.startLocation(converter: converter)
        let occ = CryptoOccurrence(path: filePath, line: loc.line, symbol: symbol)
        rawFindings.append(RawFinding(spec: spec, functions: functions, ruleModules: ruleModules, occurrence: occ))
    }

    // ── Special Security / CommonCrypto call handling ─────────────────────────────────

    private func handleSpecialCall(name: String, args: LabeledExprListSyntax, node: some SyntaxProtocol) {
        if importedModules.contains("Security") {
            handleSecurity(name: name, args: args, node: node)
        }
        if importedModules.contains("CommonCrypto") {
            handleCommonCrypto(name: name, args: args, node: node)
        }
    }

    private func handleSecurity(name: String, args: LabeledExprListSyntax, node: some SyntaxProtocol) {
        switch name {
        case "SecRandomCopyBytes":
            emit(spec: Algorithms.systemRandom, functions: [.generate], ruleModules: ["Security"],
                 symbol: "SecRandomCopyBytes", node: node)

        case "SecKeyCreateRandomKey":
            // Arg 0: attributes dictionary
            if let attrExpr = args.first?.expression {
                let (keyType, bits) = extractSecKeyAttrs(attrExpr)
                if let builder = keyType.flatMap({ secAttrKeyTypeMap[$0] }) {
                    let spec = builder(bits)
                    emit(spec: spec, functions: [.keygen], ruleModules: ["Security"],
                         symbol: "SecKeyCreateRandomKey", node: node)
                }
            }

        case "SecKeyCreateSignature", "SecKeyVerifySignature":
            // Arg 1: algorithm constant
            let fn: CryptoFunction = name == "SecKeyCreateSignature" ? .sign : .verify
            if let algArg = args.dropFirst().first?.expression {
                let algName = leafIdentifier(algArg)
                if let info = algName.flatMap({ secKeyAlgorithmConstants[$0] }) {
                    emit(spec: info.spec, functions: [fn], ruleModules: ["Security"],
                         symbol: name, node: node)
                } else {
                    emit(spec: Algorithms.unspecified(.signature), functions: [fn], ruleModules: ["Security"],
                         symbol: name, node: node)
                }
            }

        case "SecKeyCreateEncryptedData":
            if let algArg = args.dropFirst().first?.expression {
                let algName = leafIdentifier(algArg)
                if let info = algName.flatMap({ secKeyAlgorithmConstants[$0] }) {
                    emit(spec: info.spec, functions: [.encrypt], ruleModules: ["Security"],
                         symbol: name, node: node)
                } else {
                    emit(spec: Algorithms.unspecified(.pke), functions: [.encrypt],
                         ruleModules: ["Security"], symbol: name, node: node)
                }
            }

        default: break
        }
    }

    private func handleCommonCrypto(name: String, args: LabeledExprListSyntax, node: some SyntaxProtocol) {
        switch name {
        case "CCCrypt":
            let argExprs = args.map(\.expression)
            let op    = argExprs.count > 0 ? identifierText(argExprs[0]) : nil
            let alg   = argExprs.count > 1 ? identifierText(argExprs[1]) : nil
            let fn: CryptoFunction = op == "kCCDecrypt" ? .decrypt : .encrypt
            // CCCrypt is CBC without padding unless the options set ECB or PKCS7 padding.
            let options = argExprs.count > 2 ? ccOptionNames(argExprs[2]) : nil
            let mode: CryptoMode? = options.map { $0.contains("kCCOptionECBMode") ? .ecb : .cbc }
            let padding: CryptoPadding? = options.map { $0.contains("kCCOptionPKCS7Padding") ? .pkcs7 : .raw }
            if let alg, let spec = ccCipherSpecs[alg]?(mode, padding) {
                emit(spec: spec, functions: [fn], ruleModules: ["CommonCrypto"],
                     symbol: "CCCrypt", node: node)
            }

        case "CCHmac":
            if let algArg = args.first?.expression {
                let algName = identifierText(algArg)
                if let spec = algName.flatMap({ ccHmacAlgMap[$0] }) {
                    emit(spec: spec, functions: [.tag], ruleModules: ["CommonCrypto"],
                         symbol: "CCHmac", node: node)
                }
            }

        case "CCKeyDerivationPBKDF":
            // CCKeyDerivationPBKDF(alg, password, passLen, salt, saltLen, prf, rounds, key, keyLen)
            // PRF algorithm is at index 5.
            let argExprs = args.map(\.expression)
            let prf = argExprs.count > 5 ? identifierText(argExprs[5]) : nil
            let hash = prf.flatMap { ccPbkdf2PrfMap[$0] }
            emit(spec: Algorithms.pbkdf2(hash), functions: [.keyderive],
                 ruleModules: ["CommonCrypto"], symbol: "CCKeyDerivationPBKDF", node: node)

        default:
            if let spec = ccHashFunctionMap[name] {
                emit(spec: spec, functions: [.digest], ruleModules: ["CommonCrypto"],
                     symbol: name, node: node)
            }
        }
    }

    // ── AST flatten helpers ───────────────────────────────────────────────────────────

    /// Flattens `a.b<C>.d` into `(["a","b","d"], "C")`.
    private func flattenExprChain(_ expr: ExprSyntax) -> (parts: [String], genericArg: String?) {
        var parts: [String] = []
        var genericArg: String? = nil
        var current: ExprSyntax? = expr
        while let node = current {
            if let mem = node.as(MemberAccessExprSyntax.self) {
                parts.append(mem.declName.baseName.text)
                current = mem.base
            } else if let gen = node.as(GenericSpecializationExprSyntax.self) {
                if let firstArg = gen.genericArgumentClause.arguments.first {
                    switch firstArg.argument {
                    case .type(let t):
                        let (tp, _) = flattenTypeChain(t)
                        // Use only the final component (e.g. "SHA1" from "Insecure.SHA1") to match
                        // what typeChainName produces for type-annotation paths.
                        genericArg = tp.last
                    case .expr:
                        break
                    }
                }
                current = gen.expression
            } else if let ref = node.as(DeclReferenceExprSyntax.self) {
                parts.append(ref.baseName.text)
                current = nil
            } else {
                break
            }
        }
        return (parts.reversed(), genericArg)
    }

    /// Flattens `A.B<C>` type into `(["A","B"], "C")`. Processes from outermost to innermost.
    private func flattenTypeChain(_ type: TypeSyntax) -> (parts: [String], genericArg: String?) {
        var parts: [String] = []
        var genericArg: String? = nil
        var current: TypeSyntax? = type
        while let node = current {
            if let mem = node.as(MemberTypeSyntax.self) {
                if let ga = mem.genericArgumentClause?.arguments.first {
                    genericArg = genericArg ?? typeChainName(ga)
                }
                parts.append(mem.name.text)
                current = mem.baseType
            } else if let ident = node.as(IdentifierTypeSyntax.self) {
                if let ga = ident.genericArgumentClause?.arguments.first {
                    genericArg = genericArg ?? typeChainName(ga)
                }
                parts.append(ident.name.text)
                current = nil
            } else {
                break
            }
        }
        return (parts.reversed(), genericArg)
    }

    private func typeChainName(_ arg: GenericArgumentSyntax) -> String? {
        switch arg.argument {
        case .type(let t):
            let (parts, _) = flattenTypeChain(t)
            return parts.last  // just the final component: "SHA256" not "Swift.SHA256"
        case .expr:
            return nil
        }
    }

    /// Extracts the leaf identifier text from an expression (DeclRef or leading-dot MemberAccess).
    private func leafIdentifier(_ expr: ExprSyntax) -> String? {
        if let ref = expr.as(DeclReferenceExprSyntax.self) { return ref.baseName.text }
        if let mem = expr.as(MemberAccessExprSyntax.self) { return mem.declName.baseName.text }
        return nil
    }

    /// Like leafIdentifier but specifically for identifiers (not leading-dot).
    /// Unwraps `as`/`as!`/`as?` casts and single-argument type-conversion calls such as
    /// `kSecAttrKeyType as String`, `CCAlgorithm(kCCAlgorithmAES)`.
    private func identifierText(_ expr: ExprSyntax) -> String? {
        // Plain identifier
        if let ref = expr.as(DeclReferenceExprSyntax.self) { return ref.baseName.text }
        // `expr as Type` / `expr as! Type` / `expr as? Type` (resolved by the type-checker)
        if let cast = expr.as(AsExprSyntax.self) { return identifierText(cast.expression) }
        // `expr as Type` written as a SequenceExpr before type-checking
        if let seq = expr.as(SequenceExprSyntax.self),
           seq.elements.count >= 2,
           seq.elements.dropFirst().first?.is(UnresolvedAsExprSyntax.self) == true,
           let first = seq.elements.first {
            return identifierText(first)
        }
        // `TypeName(identifier)` — single-argument type-conversion wrapper (e.g. CCAlgorithm(...))
        if let call = expr.as(FunctionCallExprSyntax.self),
           call.arguments.count == 1,
           call.calledExpression.is(DeclReferenceExprSyntax.self),
           let arg = call.arguments.first {
            return identifierText(arg.expression)
        }
        return nil
    }

    /// The `kCCOption*` flags an options argument sets, such as `CCOptions(kCCOptionECBMode | kCCOptionPKCS7Padding)`
    /// or `0`; nil when they are not spelled out, as with a variable.
    private func ccOptionNames(_ expr: ExprSyntax) -> Set<String>? {
        if expr.is(IntegerLiteralExprSyntax.self) { return [] }
        if let name = identifierText(expr) { return name.hasPrefix("kCCOption") ? [name] : nil }
        if let seq = expr.as(SequenceExprSyntax.self) {
            var names: Set<String> = []
            for element in seq.elements where !element.is(BinaryOperatorExprSyntax.self) {
                guard let more = ccOptionNames(element) else { return nil }
                names.formUnion(more)
            }
            return names
        }
        if let inf = expr.as(InfixOperatorExprSyntax.self),
           let left = ccOptionNames(inf.leftOperand), let right = ccOptionNames(inf.rightOperand) {
            return left.union(right)
        }
        if let call = expr.as(FunctionCallExprSyntax.self), call.calledExpression.is(DeclReferenceExprSyntax.self),
           call.arguments.count == 1, let arg = call.arguments.first {
            return ccOptionNames(arg.expression)
        }
        if let tuple = expr.as(TupleExprSyntax.self), tuple.elements.count == 1, let only = tuple.elements.first {
            return ccOptionNames(only.expression)
        }
        return nil
    }

    /// Extracts kSecAttrKeyType and kSecAttrKeySizeInBits from a dictionary literal expression.
    /// Unwraps `as Type` casts (SequenceExpr or AsExpr) to reach the underlying dictionary.
    private func extractSecKeyAttrs(_ expr: ExprSyntax) -> (keyType: String?, bits: Int?) {
        // `[...] as CFDictionary` is parsed as SequenceExpr([dict, UnresolvedAs, TypeExpr]).
        // Also handle resolved AsExprSyntax just in case.
        let inner: ExprSyntax
        if let seq = expr.as(SequenceExprSyntax.self),
           let first = seq.elements.first {
            inner = first
        } else if let cast = expr.as(AsExprSyntax.self) {
            inner = cast.expression
        } else {
            inner = expr
        }
        guard let dict = inner.as(DictionaryExprSyntax.self),
              case .elements(let elems) = dict.content else { return (nil, nil) }
        var keyType: String? = nil
        var bits: Int? = nil
        for elem in elems {
            let keyName = identifierText(elem.key)
            switch keyName {
            case "kSecAttrKeyType":
                keyType = identifierText(elem.value)
            case "kSecAttrKeySizeInBits":
                if let lit = elem.value.as(IntegerLiteralExprSyntax.self) {
                    bits = Int(lit.literal.text)
                }
            default: break
            }
        }
        return (keyType, bits)
    }

    /// Returns true when `node`'s parent is a type or generic-argument node that already handles
    /// this node's content, so it must not be visited again.
    ///
    /// - Base of a MemberTypeSyntax: covered by the outer's flattenTypeChain.
    /// - Child of IdentifierTypeSyntax: covered by the outer's generic-arg extraction.
    /// - Generic argument of a type or expression that matches a rule: the rule's makeSpec already
    ///   uses the generic arg; re-visiting would double-report it.
    ///   Exception: when the outer type/expression does NOT match any rule (e.g.
    ///   `Optional<P256.Signing.PrivateKey>`), the inner type must be visited independently.
    private func parentIsTypeNode(_ node: Syntax) -> Bool {
        guard let parent = node.parent else { return false }
        if parent.is(MemberTypeSyntax.self) { return true }
        if parent.is(IdentifierTypeSyntax.self) { return true }
        // GenericArgumentSyntax -> GenericArgumentListSyntax -> GenericArgumentClauseSyntax
        guard parent.is(GenericArgumentSyntax.self),
              let clause = parent.parent?.parent?.as(GenericArgumentClauseSyntax.self) else { return false }
        let outer = clause.parent
        // Type-annotation context: check whether the outer IdentifierType/MemberType matches a rule.
        if let ident = outer?.as(IdentifierTypeSyntax.self) {
            let (parts, _) = flattenTypeChain(TypeSyntax(ident))
            return matchRule(parts: parts, importedModules: importedModules) != nil
        }
        if let mem = outer?.as(MemberTypeSyntax.self) {
            let (parts, _) = flattenTypeChain(TypeSyntax(mem))
            return matchRule(parts: parts, importedModules: importedModules) != nil
        }
        // Expression context: GenericSpecializationExprSyntax (e.g. HMAC<SHA256>) also owns the
        // generic arg; the expression visitor handles it via flattenExprChain.
        if outer?.is(GenericSpecializationExprSyntax.self) == true { return true }
        return false
    }
}

// MARK: - Set extension

extension Set {
    func intersects(_ other: Set<Element>) -> Bool { !isDisjoint(with: other) }
}
