export interface ZipEntry {
    name: string;
    read: () => Buffer;
}
export declare function openZip(filePath: string): ZipEntry[];
export declare function readZipEntryByBasename(entries: ZipEntry[], basename: string): Buffer | null;
//# sourceMappingURL=zip.d.ts.map