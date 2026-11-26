
// ==========================================
// MOBILE SCANNER - GAVIAO
// MOTOR DE COMPARACAO DE ARQUIVOS
// ==========================================

const referenceInput = document.getElementById("referenceInput");
const playerInput = document.getElementById("playerInput");

const referenceName = document.getElementById("referenceName");
const playerName = document.getElementById("playerName");

const compareButton = document.getElementById("compareButton");

const totalFiles = document.getElementById("totalFiles");
const suspiciousFiles = document.getElementById("suspiciousFiles");
const modifiedFiles = document.getElementById("modifiedFiles");

const progressBar = document.getElementById("progressBar");
const statusText = document.getElementById("status");
const report = document.getElementById("report");

const MAX_HASH_SIZE = 100 * 1024 * 1024;
const MAX_TEXT_SIZE = 1024 * 1024;

const visualExtensions = [
    ".txd", ".dff", ".png", ".jpg", ".jpeg",
    ".bmp", ".dds", ".tga", ".webp"
];

const textExtensions = [
    ".txt", ".ini", ".cfg", ".lua",
    ".cs", ".json", ".xml", ".log"
];

const suspiciousNames = [
    "aimbot",
    "silentaim",
    "silent_aim",
    "wallhack",
    "triggerbot",
    "cheat",
    "hack",
    "injector",
    "modmenu"
];

const suspiciousPatterns = [
    /aimbot/i,
    /silent.?aim/i,
    /wallhack/i,
    /triggerbot/i,
    /memory.?hack/i,
    /aim.?lock/i,
    /cheat.?engine/i
];

// ==========================================
// FUNCOES BASICAS
// ==========================================

function getExtension(name) {
    const position = name.lastIndexOf(".");
    return position >= 0
        ? name.substring(position).toLowerCase()
        : "";
}

function getRelativePath(file) {
    let path = file.webkitRelativePath || file.name;

    path = path.replace(/\\/g, "/");

    const parts = path.split("/");

    if (parts.length > 1) {
        parts.shift();
    }

    return parts.join("/").toLowerCase();
}

function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}

function formatDate(timestamp) {
    return new Date(timestamp).toLocaleString("pt-BR");
}

function isVisualFile(file) {
    return visualExtensions.includes(getExtension(file.name));
}

function hasSuspiciousName(file) {
    const name = file.name.toLowerCase();

    return suspiciousNames.some(term => name.includes(term));
}

// ==========================================
// SELECAO DAS PASTAS
// ==========================================

function updateButton() {
    compareButton.disabled =
        referenceInput.files.length === 0 ||
        playerInput.files.length === 0;
}

referenceInput.addEventListener("change", () => {
    if (referenceInput.files.length > 0) {
        referenceName.textContent =
            referenceInput.files.length + " arquivos selecionados";
    } else {
        referenceName.textContent =
            "Nenhuma pasta original selecionada";
    }

    updateButton();
});

playerInput.addEventListener("change", () => {
    if (playerInput.files.length > 0) {
        playerName.textContent =
            playerInput.files.length + " arquivos selecionados";
    } else {
        playerName.textContent =
            "Nenhuma pasta do jogador selecionada";
    }

    updateButton();
});

// ==========================================
// HASH SHA-256
// ==========================================

async function calculateHash(file) {
    if (!window.crypto || !window.crypto.subtle) {
        return null;
    }

    if (file.size > MAX_HASH_SIZE) {
        return null;
    }

    try {
        const buffer = await file.arrayBuffer();

        const hashBuffer = await crypto.subtle.digest(
            "SHA-256",
            buffer
        );

        return Array.from(new Uint8Array(hashBuffer))
            .map(byte => byte.toString(16).padStart(2, "0"))
            .join("");

    } catch (error) {
        return null;
    }
}

// ==========================================
// ANALISE DE CONTEUDO LEGIVEL
// ==========================================

async function inspectText(file) {
    const extension = getExtension(file.name);

    if (!textExtensions.includes(extension)) {
        return [];
    }

    if (file.size > MAX_TEXT_SIZE) {
        return [];
    }

    try {
        const content = await file.text();

        return suspiciousPatterns
            .filter(pattern => pattern.test(content))
            .map(pattern => pattern.source);

    } catch (error) {
        return [];
    }
}

// ==========================================
// MAPA DOS ARQUIVOS
// ==========================================

function createFileMap(fileList) {
    const map = new Map();

    for (const file of fileList) {
        const path = getRelativePath(file);

        if (!map.has(path)) {
            map.set(path, file);
        }
    }

    return map;
}

// ==========================================
// RELATORIO
// ==========================================

function addReport(title, description, type = "normal") {
    const colors = {
        normal: "#cccccc",
        visual: "#42d66b",
        warning: "#ffb347",
        danger: "#ff5555"
    };

    const color = colors[type] || colors.normal;

    const item = document.createElement("div");

    item.style.color = color;
    item.style.marginBottom = "10px";
    item.style.overflowWrap = "anywhere";

    item.innerHTML =
        "<strong>" + escapeHTML(title) + "</strong><br>" +
        escapeHTML(description);

    report.appendChild(item);
}

// ==========================================
// COMPARACAO PRINCIPAL
// ==========================================

async function startComparison() {

    const originalFiles = createFileMap(referenceInput.files);
    const playerFiles = createFileMap(playerInput.files);

    const paths = Array.from(playerFiles.keys());

    let analyzed = 0;
    let suspicious = 0;
    let modified = 0;
    let added = 0;
    let missing = 0;
    let visualChanges = 0;
    let dateDifferences = 0;
    let hashUnavailable = 0;

    compareButton.disabled = true;

    report.innerHTML = "";

    progressBar.style.width = "0%";

    totalFiles.textContent = "0";
    suspiciousFiles.textContent = "0";
    modifiedFiles.textContent = "0";

    statusText.textContent = "INICIANDO COMPARACAO...";

    addReport(
        "ANALISE INICIADA",
        "Comparando a pasta original com a pasta do jogador."
    );

    for (let index = 0; index < paths.length; index++) {

        const path = paths[index];

        const original = originalFiles.get(path);
        const player = playerFiles.get(path);

        analyzed++;

        if (!original) {

            added++;

            const findings = await inspectText(player);

            if (hasSuspiciousName(player) || findings.length > 0) {

                suspicious++;

                addReport(
                    "ARQUIVO NOVO COM INDICIO SUSPEITO",
                    path + " | Necessita de investigacao.",
                    "danger"
                );

            } else if (isVisualFile(player)) {

                visualChanges++;

                addReport(
                    "NOVO ARQUIVO VISUAL",
                    path + " | Pode ser uma personalizacao visual.",
                    "visual"
                );

            } else {

                addReport(
                    "ARQUIVO ADICIONADO",
                    path + " | Nao existe na pasta original.",
                    "warning"
                );
            }

        } else {

            const originalHash = await calculateHash(original);
            const playerHash = await calculateHash(player);

            if (original.lastModified !== player.lastModified) {
                dateDifferences++;
            }

            if (originalHash && playerHash) {

                if (originalHash !== playerHash) {

                    modified++;

                    if (isVisualFile(player)) {

                        visualChanges++;

                        addReport(
                            "MODIFICACAO VISUAL",
                            path + " | Conteudo diferente do original. Revisar como possivel personalizacao.",
                            "visual"
                        );

                    } else {

                        const findings = await inspectText(player);

                        if (
                            hasSuspiciousName(player) ||
                            findings.length > 0
                        ) {

                            suspicious++;

                            addReport(
                                "ARQUIVO ALTERADO COM INDICIO SUSPEITO",
                                path + " | Assinatura suspeita encontrada.",
                                "danger"
                            );

                        } else {

                            addReport(
                                "ARQUIVO MODIFICADO",
                                path + " | O conteudo e diferente da referencia.",
                                "warning"
                            );
                        }
                    }
                }

            } else {

                hashUnavailable++;

                if (original.size !== player.size) {

                    modified++;

                    addReport(
                        "TAMANHO DIFERENTE",
                        path + " | Hash indisponivel. Precisa de verificacao.",
                        "warning"
                    );

                } else if (
                    original.lastModified !== player.lastModified
                ) {

                    addReport(
                        "DATA DIFERENTE",
                        path + " | A data mudou, mas isso nao prova alteracao.",
                        "warning"
                    );
                }
            }
        }

        const percentage = Math.round(
            ((index + 1) / paths.length) * 100
        );

        progressBar.style.width = percentage + "%";

        totalFiles.textContent = analyzed;
        suspiciousFiles.textContent = suspicious;
        modifiedFiles.textContent = modified;

        statusText.textContent =
            "ANALISANDO: " + percentage + "%";

        await new Promise(resolve => setTimeout(resolve, 0));
    }

    // Arquivos que existem na referencia, mas nao no jogador

    for (const path of originalFiles.keys()) {

        if (!playerFiles.has(path)) {

            missing++;

            addReport(
                "ARQUIVO AUSENTE",
                path + " | Existe na referencia, mas nao na pasta do jogador.",
                "warning"
            );
        }
    }

    statusText.textContent = "COMPARACAO CONCLUIDA";

    progressBar.style.width = "100%";

    addReport(
        "RESUMO FINAL",
        "Arquivos analisados: " + analyzed +
        " | Alterados: " + modified +
        " | Suspeitos: " + suspicious +
        " | Adicionados: " + added +
        " | Ausentes: " + missing +
        " | Visuais: " + visualChanges +
        " | Datas diferentes: " + dateDifferences +
        " | Hash indisponivel: " + hashUnavailable,
        "normal"
    );

    addReport(
        "AVISO",
        "Datas diferentes, arquivos novos e modificacoes visuais nao provam uso de cheat. O resultado e uma triagem, nao uma acusacao.",
        "warning"
    );

    compareButton.disabled = false;
}

// ==========================================
// BOTAO COMPARAR
// ==========================================

compareButton.addEventListener("click", async () => {

    try {

        await startComparison();

    } catch (error) {

        statusText.textContent = "ERRO NA COMPARACAO";

        addReport(
            "ERRO",
            "Nao foi possivel concluir a analise. " + error.message,
            "danger"
        );

        compareButton.disabled = false;
    }
});
