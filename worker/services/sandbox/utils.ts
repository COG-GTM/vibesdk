import { applyEdits, modify } from 'jsonc-parser';
import { TemplateDetails, TemplateFile } from './sandboxTypes';

export function getTemplateImportantFiles(templateDetails: TemplateDetails, filterRedacted: boolean = true): TemplateFile[] {
    const { importantFiles, allFiles, redactedFiles } = templateDetails;

    const redactedSet = new Set(redactedFiles);
    const importantSet = new Set(importantFiles);

    const result: TemplateFile[] = [];

    for (const [filePath, fileContents] of Object.entries(allFiles)) {
        const isExactMatch = importantSet.has(filePath);
        const isMatch = isExactMatch || importantFiles.some(pattern => filePath.startsWith(pattern));

        if (isMatch) {
            const isRedacted = filterRedacted && redactedSet.has(filePath);
            const contents = isRedacted ? 'REDACTED' : fileContents;
            if (contents) {
                result.push({ filePath, fileContents: contents });
            }
        }
    }

    return result;
}

export function getTemplateFiles(templateDetails: TemplateDetails): TemplateFile[] {
    return Object.entries(templateDetails.allFiles).map(([filePath, fileContents]) => ({
        filePath,
        fileContents,
    }));
}

export function normalizeFilePath(filePath: string): string {
    const path = filePath.replace(/\\/g, '/').replace(/^[A-Za-z]:\/?/, '');
    const segments: string[] = [];

    for (const segment of path.split('/')) {
        if (!segment || segment === '.') continue;
        if (segment === '..') {
            segments.pop();
        } else {
            segments.push(segment);
        }
    }

    return segments.join('/');
}

export function isFileModifiable(filePath: string, dontTouchFiles: Iterable<string> | undefined | null): { allowed: boolean; reason?: string } {
    const normalized = normalizeFilePath(filePath);

    if (!dontTouchFiles) return { allowed: true };

    for (const pattern of dontTouchFiles) {
        const normalizedPattern = normalizeFilePath(pattern);
        if (!normalizedPattern) continue;
        if (
            normalized === normalizedPattern ||
            normalized.startsWith(`${normalizedPattern}/`) ||
            normalized.startsWith(normalizedPattern)
        ) {
            return { allowed: false, reason: `File is protected: ${normalizedPattern}` };
        }
    }

    return { allowed: true };
}

export function setJsoncTopLevelName(content: string, name: string): string {
    const edits = modify(content, ['name'], name, {
        formattingOptions: {
            tabSize: 2,
            insertSpaces: true,
            eol: '\n',
        },
    });
    return applyEdits(content, edits);
}