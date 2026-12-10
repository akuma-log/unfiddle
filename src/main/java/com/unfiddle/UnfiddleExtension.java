package com.unfiddle;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.extension.ExtensionUnloadingHandler;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.HttpRequestEditor;
import burp.api.montoya.ui.editor.HttpResponseEditor;

import javax.swing.BorderFactory;
import javax.swing.Icon;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenu;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JTree;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.TransferHandler;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableCellRenderer;
import javax.swing.table.TableRowSorter;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import javax.swing.tree.TreeSelectionModel;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Cursor;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Dimension;
import java.awt.Toolkit;
import java.awt.datatransfer.DataFlavor;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ThreadFactory;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;

/**
 * Unfiddle, SAZ/HAR/mitmproxy Traffic Importer - open Fiddler SAZ (Session Archive Zip),
 * HAR and mitmproxy flow files and browse their sessions in a Burp Proxy-style
 * viewer: a list of opened files on the left, a session table top-right, and
 * Burp request/response editors below.
 */
public class UnfiddleExtension implements BurpExtension {

    private static final String NAME = "Unfiddle, SAZ/HAR/mitmproxy Traffic Importer";
    private static final String VERSION = "1.0.0";
    private static final Pattern RAW_ENTRY =
            Pattern.compile("(?:^|/)raw/(.+)_([cs])\\.txt$", Pattern.CASE_INSENSITIVE);
    private static final Pattern ABSOLUTE_URI =
            Pattern.compile("^(https?)://([^/]+)(/.*)?$", Pattern.CASE_INSENSITIVE);

    private MontoyaApi api;

    private DefaultMutableTreeNode treeRoot;
    private DefaultTreeModel treeModel;
    private JTree fileTree;
    private JTable table;
    private SessionTableModel tableModel;
    private HttpRequestEditor requestEditor;
    private HttpResponseEditor responseEditor;
    private JLabel status;
    private LoadedFile currentFile; // file whose sessions are shown in the table
    private TableRowSorter<SessionTableModel> sorter;
    private boolean filesAscending = true; // file-list sort direction (A->Z when true)

    // Background workers for file parsing and replay. Owned here so the extension
    // can shut them down cleanly when Burp unloads it (BApp Store requirement).
    private final ExecutorService workers = Executors.newCachedThreadPool(new ThreadFactory() {
        @Override
        public Thread newThread(Runnable r) {
            Thread t = new Thread(r, "unfiddle-worker");
            t.setDaemon(true);
            return t;
        }
    });

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        api.extension().setName(NAME);
        api.userInterface().registerSuiteTab("Unfiddle", buildUi());
        api.extension().registerUnloadingHandler(new ExtensionUnloadingHandler() {
            @Override
            public void extensionUnloaded() {
                workers.shutdownNow();
                api.logging().logToOutput(NAME + " v" + VERSION + " unloaded.");
            }
        });
        api.logging().logToOutput(NAME + " v" + VERSION + " loaded.");
    }

    // --------------------------------------------------------------- UI
    private Component buildUi() {
        JPanel panel = new JPanel(new BorderLayout());

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        JButton open = new JButton("OpenFile");
        open.addActionListener(e -> chooseAndOpen());
        JButton close = new JButton("CloseFile");
        close.addActionListener(e -> closeSelectedFile());
        JButton clearAll = new JButton("ClearAll");
        clearAll.setToolTipText("Close all open files");
        clearAll.addActionListener(e -> clearAllFiles());
        JButton toSiteMap = new JButton("AddToSiteMap");
        toSiteMap.setToolTipText("Add every session in the selected file to Burp's Target site map");
        toSiteMap.addActionListener(e -> addCurrentFileToSiteMap());
        JTextField searchField = new JTextField(18);
        searchField.setToolTipText("Filter sessions by host, URL, method, MIME, title, cookies or extension");
        // FlatLaf (Burp's theme): placeholder hint + a built-in clear (X) button inside the field.
        searchField.putClientProperty("JTextField.placeholderText", "Search");
        searchField.putClientProperty("JTextField.showClearButton", Boolean.TRUE);
        searchField.getDocument().addDocumentListener(new DocumentListener() {
            @Override public void insertUpdate(DocumentEvent e) {
                applySearch(searchField.getText());
            }
            @Override public void removeUpdate(DocumentEvent e) {
                applySearch(searchField.getText());
            }
            @Override public void changedUpdate(DocumentEvent e) {
                applySearch(searchField.getText());
            }
        });
        status = new JLabel("No file loaded.");
        bar.add(open);
        bar.add(close);
        bar.add(clearAll);
        bar.add(toSiteMap);
        bar.add(searchField);
        bar.add(status);
        panel.add(bar, BorderLayout.NORTH);

        // left: tree of opened files
        treeRoot = new DefaultMutableTreeNode("Imported files");
        treeModel = new DefaultTreeModel(treeRoot);
        fileTree = new JTree(treeModel);
        fileTree.setRootVisible(false);
        fileTree.setShowsRootHandles(true);
        fileTree.getSelectionModel().setSelectionMode(TreeSelectionModel.SINGLE_TREE_SELECTION);
        fileTree.addTreeSelectionListener(e -> onFileSelected());
        fileTree.setRowHeight(18); // compact rows for the SAZ file list
        JScrollPane treeScroll = new JScrollPane(fileTree);
        treeScroll.setPreferredSize(new Dimension(170, 100));

        // clickable header above the file list: toggles A->Z / Z->A sorting
        JLabel filesHeader = new JLabel(filesHeaderText());
        filesHeader.setOpaque(true);
        filesHeader.setFont(filesHeader.getFont().deriveFont(Font.BOLD));
        filesHeader.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 1, 0, Color.GRAY),
                BorderFactory.createEmptyBorder(3, 5, 3, 5)));
        filesHeader.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        filesHeader.setToolTipText("Click to sort files A→Z / Z→A");
        filesHeader.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                filesAscending = !filesAscending;
                filesHeader.setText(filesHeaderText());
                sortFileNodes();
            }
        });
        JPanel leftPanel = new JPanel(new BorderLayout());
        leftPanel.add(filesHeader, BorderLayout.NORTH);
        leftPanel.add(treeScroll, BorderLayout.CENTER);

        // top-right: session table (rows paint their highlight colour, Burp-style)
        tableModel = new SessionTableModel();
        table = new JTable(tableModel) {
            @Override
            public Component prepareRenderer(TableCellRenderer renderer, int row, int column) {
                Component c = super.prepareRenderer(renderer, row, column);
                if (!isRowSelected(row)) {
                    Session s = tableModel.getSession(convertRowIndexToModel(row));
                    Color hl = (s != null) ? s.highlight : null;
                    if (hl != null) {
                        c.setBackground(hl);
                        c.setForeground(Color.BLACK);
                    } else {
                        // Burp-style alternating stripes, derived from the theme background.
                        c.setBackground(row % 2 == 0 ? getBackground() : stripe(getBackground()));
                        c.setForeground(getForeground());
                    }
                }
                return c;
            }
        };
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        sorter = new TableRowSorter<>(tableModel);
        // Sort the "#" column numerically (and by replay suffix), not as text.
        java.util.Comparator<String> idComparator = UnfiddleExtension::compareSessionId;
        sorter.setComparator(0, idComparator);
        table.setRowSorter(sorter);
        // Proxy-history look: no grid lines, stripes do the row separation.
        table.setShowGrid(false);
        table.setIntercellSpacing(new Dimension(0, 0));
        // Fit the columns to the viewport (no horizontal scrollbar); users drag dividers.
        table.setAutoResizeMode(JTable.AUTO_RESIZE_SUBSEQUENT_COLUMNS);
        // Starting proportions: #, Host, Method, URL, Params, Status, Length, MIME, Extension, Title, TLS, Cookies
        int[] widths = {50, 220, 60, 400, 55, 60, 70, 70, 75, 240, 40, 160};
        for (int i = 0; i < widths.length && i < table.getColumnModel().getColumnCount(); i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                onSessionSelected();
            }
        });
        installContextMenu();
        JScrollPane tableScroll = new JScrollPane(table);
        tableScroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);

        // bottom-right: Burp request/response editors (read-only)
        requestEditor = api.userInterface().createHttpRequestEditor(EditorOptions.READ_ONLY);
        responseEditor = api.userInterface().createHttpResponseEditor(EditorOptions.READ_ONLY);
        JSplitPane editors = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                requestEditor.uiComponent(), responseEditor.uiComponent());
        editors.setResizeWeight(0.5);

        JSplitPane rightSplit = new JSplitPane(JSplitPane.VERTICAL_SPLIT, tableScroll, editors);
        rightSplit.setResizeWeight(0.5);

        JSplitPane mainSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, leftPanel, rightSplit);
        mainSplit.setResizeWeight(0.12);
        mainSplit.setDividerLocation(170);

        panel.add(mainSplit, BorderLayout.CENTER);

        // Enable drag-and-drop of .saz files onto the main areas.
        panel.setTransferHandler(fileDropHandler);
        fileTree.setTransferHandler(fileDropHandler);
        table.setTransferHandler(fileDropHandler);
        treeScroll.setTransferHandler(fileDropHandler);

        return panel;
    }

    private void chooseAndOpen() {
        JFileChooser chooser = new JFileChooser();
        chooser.setAcceptAllFileFilterUsed(true);
        chooser.addChoosableFileFilter(new FileNameExtensionFilter("Fiddler SAZ (*.saz)", "saz"));
        chooser.addChoosableFileFilter(new FileNameExtensionFilter("HAR (*.har)", "har"));
        chooser.addChoosableFileFilter(
                new FileNameExtensionFilter("mitmproxy flows (*.flow, *.flows, *.mitm)", "flow", "flows", "mitm"));
        chooser.setFileFilter(new FileNameExtensionFilter(
                "SAZ / HAR / mitmproxy (*.saz, *.har, *.flow, *.mitm)",
                "saz", "har", "flow", "flows", "mitm"));
        chooser.setMultiSelectionEnabled(true);
        if (chooser.showOpenDialog(suiteFrame()) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        for (File file : chooser.getSelectedFiles()) {
            loadInBackground(file);
        }
    }

    /** Load each file on a worker thread so several files open in parallel. */
    private void loadInBackground(File file) {
        workers.execute(() -> loadFile(file));
    }

    /** Accept dropped SAZ / HAR / mitmproxy files (drag-and-drop onto the tab). */
    private final TransferHandler fileDropHandler = new TransferHandler() {
        @Override
        public boolean canImport(TransferSupport support) {
            return support.isDataFlavorSupported(DataFlavor.javaFileListFlavor);
        }

        @Override
        @SuppressWarnings("unchecked")
        public boolean importData(TransferSupport support) {
            if (!canImport(support)) {
                return false;
            }
            try {
                List<File> files = (List<File>) support.getTransferable()
                        .getTransferData(DataFlavor.javaFileListFlavor);
                int loaded = 0;
                for (File f : files) {
                    if (isSupported(f)) {
                        loadInBackground(f);
                        loaded++;
                    }
                }
                if (loaded == 0) {
                    setStatus("Dropped item(s) were not .saz / .har / mitmproxy files.");
                }
                return loaded > 0;
            } catch (Exception ex) {
                logError("drop failed", ex);
                return false;
            }
        }
    };

    private void loadFile(File file) {
        setStatus("Loading " + file.getName() + " ...");
        LoadedFile lf;
        try {
            String lower = file.getName().toLowerCase();
            if (lower.endsWith(".har")) {
                lf = parseHar(file);
            } else if (lower.endsWith(".saz")) {
                lf = parseSaz(file);
            } else {
                lf = parseMitm(file); // .flow / .flows / .mitm
            }
        } catch (Exception ex) {
            logError("failed to open " + file, ex);
            setStatus("ERROR: " + ex.getMessage());
            return;
        }
        for (Session s : lf.sessions) {
            s.source = lf.name;
        }
        SwingUtilities.invokeLater(() -> {
            treeRoot.add(new DefaultMutableTreeNode(lf));
            sortFileNodes();
            selectFileNode(lf);
            setStatus(lf.name + ": " + lf.sessions.size() + " sessions ("
                    + lf.skipped + " skipped)");
        });
    }

    /** Header text showing the current file-list sort direction. */
    private String filesHeaderText() {
        return filesAscending ? " Files  ▲ A–Z" : " Files  ▼ Z–A";
    }

    /** Sort the file nodes by name (A->Z or Z->A), keeping the current selection. */
    private void sortFileNodes() {
        int n = treeRoot.getChildCount();
        if (n == 0) {
            return;
        }
        List<DefaultMutableTreeNode> nodes = new ArrayList<>();
        for (int i = 0; i < n; i++) {
            nodes.add((DefaultMutableTreeNode) treeRoot.getChildAt(i));
        }
        nodes.sort((a, b) -> {
            int cmp = fileNameOf(a).compareToIgnoreCase(fileNameOf(b));
            return filesAscending ? cmp : -cmp;
        });
        Object selected = selectedUserObject();
        treeRoot.removeAllChildren();
        for (DefaultMutableTreeNode node : nodes) {
            treeRoot.add(node);
        }
        treeModel.reload();
        if (selected != null) {
            selectFileNode(selected);
        }
    }

    private static String fileNameOf(DefaultMutableTreeNode node) {
        Object o = node.getUserObject();
        return (o instanceof LoadedFile) ? ((LoadedFile) o).name : String.valueOf(o);
    }

    private Object selectedUserObject() {
        TreePath p = fileTree.getSelectionPath();
        return (p == null) ? null
                : ((DefaultMutableTreeNode) p.getLastPathComponent()).getUserObject();
    }

    /** Select the tree node whose file is {@code userObject} and scroll it into view. */
    private void selectFileNode(Object userObject) {
        for (int i = 0; i < treeRoot.getChildCount(); i++) {
            DefaultMutableTreeNode node = (DefaultMutableTreeNode) treeRoot.getChildAt(i);
            if (node.getUserObject() == userObject) {
                TreePath p = new TreePath(node.getPath());
                fileTree.setSelectionPath(p);
                fileTree.scrollPathToVisible(p);
                return;
            }
        }
    }

    private void closeSelectedFile() {
        TreePath path = fileTree.getSelectionPath();
        if (path == null) {
            return;
        }
        DefaultMutableTreeNode node = (DefaultMutableTreeNode) path.getLastPathComponent();
        if (node == treeRoot || node.getParent() == null) {
            return;
        }
        Object obj = node.getUserObject();
        if (obj instanceof LoadedFile && ((LoadedFile) obj).dirty) {
            LoadedFile lf = (LoadedFile) obj;
            int choice = JOptionPane.showConfirmDialog(suiteFrame(),
                    "You added replay log(s) to \"" + lf.name + "\".\n"
                            + "Save them as a new .saz file before closing?",
                    "Traffic Importer - save replays?",
                    JOptionPane.YES_NO_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
            if (choice == JOptionPane.CANCEL_OPTION || choice == JOptionPane.CLOSED_OPTION) {
                return; // keep the file open
            }
            if (choice == JOptionPane.YES_OPTION) {
                // Zip + write off the EDT so a large archive doesn't freeze Burp's UI.
                final int count = lf.sessions.size();
                setStatus("Saving " + lf.name + " ...");
                workers.execute(() -> {
                    try {
                        File out = saveAsNewSaz(lf);
                        SwingUtilities.invokeLater(() -> {
                            setStatus("Saved " + out.getName() + " (" + count + " sessions).");
                            removeFileNode(node);
                        });
                    } catch (Exception ex) {
                        logError("save failed", ex);
                        SwingUtilities.invokeLater(() -> {
                            JOptionPane.showMessageDialog(suiteFrame(),
                                    "Save failed: " + ex.getMessage(),
                                    "Traffic Importer", JOptionPane.ERROR_MESSAGE);
                            setStatus("Save failed: " + ex.getMessage());
                        });
                        // keep the file open on a failed save
                    }
                });
                return; // the worker removes the node once the save completes
            }
        }
        // Not dirty, or user chose "No": close immediately.
        removeFileNode(node);
        setStatus("  No file selected.");
    }

    /** Remove a file node from the tree and clear the table/editors (EDT only). */
    private void removeFileNode(DefaultMutableTreeNode node) {
        treeModel.removeNodeFromParent(node);
        currentFile = null;
        tableModel.setSessions(new ArrayList<>());
        clearEditors();
    }

    /** Close every open file, offering once to save any with unsaved replay logs. */
    private void clearAllFiles() {
        if (treeRoot.getChildCount() == 0) {
            setStatus("No files to clear.");
            return;
        }
        List<LoadedFile> dirty = new ArrayList<>();
        for (int i = 0; i < treeRoot.getChildCount(); i++) {
            Object o = ((DefaultMutableTreeNode) treeRoot.getChildAt(i)).getUserObject();
            if (o instanceof LoadedFile && ((LoadedFile) o).dirty) {
                dirty.add((LoadedFile) o);
            }
        }
        if (!dirty.isEmpty()) {
            int choice = JOptionPane.showConfirmDialog(suiteFrame(),
                    dirty.size() + " file(s) have unsaved replay log(s).\n"
                            + "Save them as new .saz files before closing all?",
                    "Traffic Importer - save replays?",
                    JOptionPane.YES_NO_CANCEL_OPTION, JOptionPane.QUESTION_MESSAGE);
            if (choice == JOptionPane.CANCEL_OPTION || choice == JOptionPane.CLOSED_OPTION) {
                return; // keep everything open
            }
            if (choice == JOptionPane.YES_OPTION) {
                final List<LoadedFile> toSave = new ArrayList<>(dirty);
                setStatus("Saving " + toSave.size() + " file(s) ...");
                workers.execute(() -> {
                    int saved = 0;
                    List<String> failed = new ArrayList<>();
                    for (LoadedFile lf : toSave) {
                        try {
                            saveAsNewSaz(lf);
                            saved++;
                        } catch (Exception ex) {
                            logError("save failed for " + lf.name, ex);
                            failed.add(lf.name);
                        }
                    }
                    final int savedCount = saved;
                    SwingUtilities.invokeLater(() -> {
                        if (failed.isEmpty()) {
                            removeAllFileNodes();
                            setStatus("Saved " + savedCount + " file(s) and closed all.");
                        } else {
                            JOptionPane.showMessageDialog(suiteFrame(),
                                    "Could not save: " + String.join(", ", failed)
                                            + "\nNo files were closed.",
                                    "Traffic Importer", JOptionPane.ERROR_MESSAGE);
                            setStatus("Clear all aborted: " + failed.size() + " save(s) failed.");
                        }
                    });
                });
                return; // the worker clears the tree once saving completes
            }
        }
        removeAllFileNodes();
        setStatus("Closed all files.");
    }

    /** Remove every file node and clear the table/editors (EDT only). */
    private void removeAllFileNodes() {
        treeRoot.removeAllChildren();
        treeModel.reload();
        currentFile = null;
        tableModel.setSessions(new ArrayList<>());
        clearEditors();
    }

    /** Live search: show only sessions whose text columns contain the term (case-insensitive). */
    private void applySearch(String term) {
        if (sorter == null) {
            return;
        }
        final String q = (term == null) ? "" : term.trim().toLowerCase();
        if (q.isEmpty()) {
            sorter.setRowFilter(null);
            return;
        }
        sorter.setRowFilter(new RowFilter<SessionTableModel, Integer>() {
            @Override
            public boolean include(Entry<? extends SessionTableModel, ? extends Integer> entry) {
                Session s = tableModel.getSession(entry.getIdentifier());
                if (s == null) {
                    return true;
                }
                String hay = (s.host + " " + s.method + " " + s.url + " " + s.mime + " "
                        + s.title + " " + s.cookies + " " + s.ext).toLowerCase();
                return hay.contains(q);
            }
        });
    }

    private void onFileSelected() {
        TreePath path = fileTree.getSelectionPath();
        if (path == null) {
            return;
        }
        Object obj = ((DefaultMutableTreeNode) path.getLastPathComponent()).getUserObject();
        if (obj instanceof LoadedFile) {
            LoadedFile lf = (LoadedFile) obj;
            currentFile = lf;
            tableModel.setSessions(lf.sessions);
            clearEditors();
            setStatus(lf.name + ": " + lf.sessions.size() + " sessions");
        }
    }

    private void onSessionSelected() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return;
        }
        int modelRow = table.convertRowIndexToModel(viewRow);
        Session s = tableModel.getSession(modelRow);
        if (s == null) {
            return;
        }
        requestEditor.setRequest(s.request);
        responseEditor.setResponse(s.response != null ? s.response : HttpResponse.httpResponse());
    }

    private void clearEditors() {
        requestEditor.setRequest(HttpRequest.httpRequest(""));
        responseEditor.setResponse(HttpResponse.httpResponse());
    }

    // ---------------------------------------------------- right-click menu
    private interface SessionAction {
        void run(Session s) throws Exception;
    }

    private JMenuItem menuItem(String label, boolean needsResponse, SessionAction action) {
        JMenuItem item = new JMenuItem(label);
        item.addActionListener(e -> {
            Session s = selectedSession();
            if (s == null) {
                return;
            }
            if (needsResponse && s.response == null) {
                setStatus(label + ": no response in this session.");
                return;
            }
            try {
                action.run(s);
            } catch (Exception ex) {
                logError(label + " failed", ex);
            }
        });
        return item;
    }

    private void installContextMenu() {
        JPopupMenu menu = new JPopupMenu();
        menu.add(menuItem("Send request (replay now)", false, this::replay));
        menu.add(menuItem("Send request via HTTP", false, s -> replayVia(s, false)));
        menu.add(menuItem("Send request via HTTPS", false, s -> replayVia(s, true)));
        menu.addSeparator();
        menu.add(menuItem("Send to Repeater", false,
                s -> api.repeater().sendToRepeater(s.request, tabLabel(s))));
        menu.add(menuItem("Send to Intruder", false,
                s -> api.intruder().sendToIntruder(s.request)));
        menu.addSeparator();
        menu.add(menuItem("Send to Comparer (request)", false,
                s -> api.comparer().sendToComparer(s.request.toByteArray())));
        menu.add(menuItem("Send to Comparer (response)", true,
                s -> api.comparer().sendToComparer(s.response.toByteArray())));
        menu.add(menuItem("Send to Decoder", false,
                s -> api.decoder().sendToDecoder(s.request.toByteArray())));
        menu.add(menuItem("Send to Organizer", false,
                s -> {
                    if (s.response != null) {
                        api.organizer().sendToOrganizer(
                                HttpRequestResponse.httpRequestResponse(s.request, s.response));
                    } else {
                        api.organizer().sendToOrganizer(s.request);
                    }
                }));
        menu.add(menuItem("Add to Site Map", false,
                s -> {
                    api.siteMap().add(siteMapEntry(s));
                    setStatus("Added #" + s.id + " to Site Map.");
                }));
        menu.addSeparator();
        menu.add(buildHighlightMenu());
        menu.addSeparator();
        menu.add(menuItem("Copy URL", false,
                s -> {
                    copyToClipboard(s.request.url());
                    setStatus("Copied URL.");
                }));
        menu.add(menuItem("Copy as curl", false,
                s -> {
                    copyToClipboard(toCurl(s.request));
                    setStatus("Copied curl command.");
                }));

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                maybeShow(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybeShow(e);
            }

            private void maybeShow(MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = table.rowAtPoint(e.getPoint());
                if (row >= 0 && !table.isRowSelected(row)) {
                    table.setRowSelectionInterval(row, row);
                }
                if (table.getSelectedRow() >= 0) {
                    menu.show(table, e.getX(), e.getY());
                }
            }
        });
    }

    // Burp Proxy-style row highlight colours (name -> colour), in menu order.
    private static final LinkedHashMap<String, Color> HIGHLIGHTS = new LinkedHashMap<>();
    static {
        HIGHLIGHTS.put("Red", new Color(255, 160, 160));
        HIGHLIGHTS.put("Orange", new Color(255, 200, 130));
        HIGHLIGHTS.put("Yellow", new Color(255, 245, 140));
        HIGHLIGHTS.put("Green", new Color(170, 240, 150));
        HIGHLIGHTS.put("Cyan", new Color(150, 230, 235));
        HIGHLIGHTS.put("Blue", new Color(170, 200, 255));
        HIGHLIGHTS.put("Pink", new Color(255, 190, 215));
        HIGHLIGHTS.put("Magenta", new Color(230, 170, 235));
        HIGHLIGHTS.put("Gray", new Color(200, 200, 200));
    }

    /** The "Highlight" submenu: the Burp colours plus "None" to clear. */
    private JMenu buildHighlightMenu() {
        JMenu sub = new JMenu("Highlight");
        sub.add(colorItem("None", null));
        for (Map.Entry<String, Color> e : HIGHLIGHTS.entrySet()) {
            sub.add(colorItem(e.getKey(), e.getValue()));
        }
        return sub;
    }

    private JMenuItem colorItem(String name, Color color) {
        JMenuItem item = new JMenuItem(name, swatch(color));
        item.addActionListener(e -> {
            Session s = selectedSession();
            if (s == null) {
                return;
            }
            s.highlight = color;
            table.repaint();
            setStatus(color == null
                    ? "Cleared highlight on #" + s.id
                    : "Highlighted #" + s.id + " " + name.toLowerCase());
        });
        return item;
    }

    /** Alternate stripe shade: lighten a dark theme background, darken a light one. */
    private static Color stripe(Color base) {
        int brightness = (base.getRed() + base.getGreen() + base.getBlue()) / 3;
        int d = brightness < 128 ? 14 : -14;
        return new Color(clamp(base.getRed() + d), clamp(base.getGreen() + d), clamp(base.getBlue() + d));
    }

    private static int clamp(int v) {
        return v < 0 ? 0 : (v > 255 ? 255 : v);
    }

    /** A small colour swatch icon for the highlight menu (hollow box for "None"). */
    private static Icon swatch(Color color) {
        return new Icon() {
            @Override public int getIconWidth() {
                return 14;
            }
            @Override public int getIconHeight() {
                return 14;
            }
            @Override public void paintIcon(Component comp, Graphics g, int x, int y) {
                if (color != null) {
                    g.setColor(color);
                    g.fillRect(x, y, 14, 14);
                }
                g.setColor(Color.GRAY);
                g.drawRect(x, y, 13, 13);
            }
        };
    }

    private Session selectedSession() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        return tableModel.getSession(table.convertRowIndexToModel(viewRow));
    }

    /** Repeater/tab label: source filename (with extension) + session id. */
    private static String tabLabel(Session s) {
        String base = (s.source == null || s.source.isEmpty()) ? "Capture" : s.source;
        return base + " #" + s.id;
    }

    /** Re-issue the stored request live through Burp, keeping its original scheme/port. */
    private void replay(Session s) {
        sendAndAddLog(s, s.request, s.request.httpService().secure() ? "https" : "http");
    }

    /** Re-issue the request forced over HTTP (port 80) or HTTPS (port 443) to the same host. */
    private void replayVia(Session s, boolean secure) {
        int port = secure ? 443 : 80;
        HttpRequest req = s.request.withService(HttpService.httpService(s.host, port, secure));
        sendAndAddLog(s, req, secure ? "https" : "http");
    }

    /**
     * Send the request live, then append the result as a new log row (e.g. "0-R1")
     * so the replay is distinguishable from the original capture.
     */
    private void sendAndAddLog(Session origin, HttpRequest request, String via) {
        final LoadedFile targetFile = currentFile;
        setStatus("Sending " + via + "://" + request.httpService().host() + " ...");
        workers.execute(() -> {
            try {
                HttpRequestResponse rr = api.http().sendRequest(request);
                HttpResponse resp = rr.response();
                SwingUtilities.invokeLater(() -> {
                    String newId = (targetFile != null)
                            ? nextReplayId(origin, targetFile) : origin.id + "-R";
                    Session logged = new Session(newId, rr.request(), resp);
                    logged.source = origin.source;
                    if (targetFile != null) {
                        targetFile.sessions.add(logged);
                        targetFile.dirty = true;
                        refreshFileNode(targetFile);
                        if (targetFile == currentFile) {
                            int modelRow = tableModel.getRowCount() - 1;
                            tableModel.rowInserted(modelRow);
                            // -1 when an active search filter hides the new replay row.
                            int viewRow = table.convertRowIndexToView(modelRow);
                            if (viewRow >= 0) {
                                table.setRowSelectionInterval(viewRow, viewRow);
                                table.scrollRectToVisible(table.getCellRect(viewRow, 0, true));
                            }
                        }
                    } else {
                        requestEditor.setRequest(rr.request());
                        responseEditor.setResponse(resp != null ? resp : HttpResponse.httpResponse());
                    }
                    if (resp != null) {
                        setStatus("Replayed #" + origin.id + " via " + via + " -> " + newId + ": "
                                + (resp.statusCode() & 0xFFFF) + ", " + resp.body().length() + " bytes");
                    } else {
                        setStatus("Replayed #" + origin.id + " via " + via + " -> " + newId + ": no response");
                    }
                });
            } catch (Exception ex) {
                logError("replay #" + origin.id + " via " + via + " failed", ex);
                setStatus("Replay failed: " + ex.getMessage());
            }
        });
    }

    /** Wrap a session as an HttpRequestResponse for the site map / Burp tools. */
    private static HttpRequestResponse siteMapEntry(Session s) {
        return HttpRequestResponse.httpRequestResponse(s.request, s.response);
    }

    /** Add every session of the currently selected file to Burp's Target site map. */
    private void addCurrentFileToSiteMap() {
        LoadedFile lf = currentFile;
        if (lf == null || lf.sessions.isEmpty()) {
            setStatus("No file selected to add to Site Map.");
            return;
        }
        final List<Session> snapshot = new ArrayList<>(lf.sessions);
        final String name = lf.name;
        setStatus("Adding " + snapshot.size() + " sessions from " + name + " to Site Map ...");
        workers.execute(() -> {
            int added = 0;
            for (Session s : snapshot) {
                try {
                    api.siteMap().add(siteMapEntry(s));
                    added++;
                } catch (Exception ex) {
                    logError("Site Map add #" + s.id + " failed", ex);
                }
            }
            setStatus("Added " + added + " of " + snapshot.size()
                    + " sessions from " + name + " to Site Map.");
        });
    }

    /** Next free replay id for an original row, e.g. origin "0" -> "0-R1", "0-R2", ... */
    private static String nextReplayId(Session origin, LoadedFile file) {
        String root = origin.id.replaceFirst("-R\\d+$", "");
        String prefix = root + "-R";
        int max = 0;
        for (Session s : file.sessions) {
            if (s.id.startsWith(prefix)) {
                try {
                    max = Math.max(max, Integer.parseInt(s.id.substring(prefix.length())));
                } catch (NumberFormatException ignore) {
                    // not a numeric replay suffix
                }
            }
        }
        return prefix + (max + 1);
    }

    private void refreshFileNode(LoadedFile lf) {
        for (int i = 0; i < treeRoot.getChildCount(); i++) {
            DefaultMutableTreeNode n = (DefaultMutableTreeNode) treeRoot.getChildAt(i);
            if (n.getUserObject() == lf) {
                treeModel.nodeChanged(n);
                break;
            }
        }
    }

    private static void copyToClipboard(String text) {
        Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new StringSelection(text), null);
    }

    /** Render an HttpRequest as a copy-pasteable curl command (single-quote shell escaping). */
    private static String toCurl(HttpRequest request) {
        StringBuilder sb = new StringBuilder("curl -i -s -X ");
        sb.append(shellQuote(request.method()));
        sb.append(" ").append(shellQuote(request.url()));
        for (HttpHeader h : request.headers()) {
            String name = h.name();
            // Host is implied by the URL; curl sets these itself.
            if (name.equalsIgnoreCase("Host") || name.equalsIgnoreCase("Content-Length")) {
                continue;
            }
            sb.append(" \\\n  -H ").append(shellQuote(name + ": " + h.value()));
        }
        String body = request.bodyToString();
        if (body != null && !body.isEmpty()) {
            sb.append(" \\\n  --data-raw ").append(shellQuote(body));
        }
        return sb.toString();
    }

    private static String shellQuote(String s) {
        // Wrap in single quotes; escape embedded single quotes as '\'' .
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private void setStatus(String msg) {
        SwingUtilities.invokeLater(() -> status.setText("  " + msg));
        api.logging().logToOutput("Traffic Importer: " + msg);
    }

    /** The main Burp window, used as the parent for dialogs and file choosers. */
    private Component suiteFrame() {
        return api.userInterface().swingUtils().suiteFrame();
    }

    /** Log a failure with its full stack trace to the extension error stream. */
    private void logError(String context, Throwable t) {
        StringWriter sw = new StringWriter();
        t.printStackTrace(new PrintWriter(sw));
        api.logging().logToError("Traffic Importer: " + context + "\n" + sw);
    }

    // ----------------------------------------------------------- SAZ load
    private LoadedFile parseSaz(File file) throws Exception {
        List<Session> sessions = new ArrayList<>();
        int skipped = 0;
        try (ZipFile zf = new ZipFile(file)) {
            Map<String, ZipEntry> reqs = new TreeMap<>(UnfiddleExtension::compareSessionId);
            Map<String, ZipEntry> resps = new TreeMap<>(UnfiddleExtension::compareSessionId);
            Enumeration<? extends ZipEntry> en = zf.entries();
            while (en.hasMoreElements()) {
                ZipEntry entry = en.nextElement();
                Matcher m = RAW_ENTRY.matcher(entry.getName().replace('\\', '/'));
                if (!m.find()) {
                    continue;
                }
                if (m.group(2).equalsIgnoreCase("c")) {
                    reqs.put(m.group(1), entry);
                } else {
                    resps.put(m.group(1), entry);
                }
            }
            for (Map.Entry<String, ZipEntry> e : reqs.entrySet()) {
                String id = e.getKey();
                try {
                    byte[] reqBytes = readAll(zf, e.getValue());
                    Parsed p = parseRequest(reqBytes);
                    byte[] respBytes = null;
                    ZipEntry respEntry = resps.get(id);
                    if (respEntry != null) {
                        respBytes = readAll(zf, respEntry);
                    }
                    sessions.add(buildSession(id, p.host, p.port, p.secure, p.request, respBytes));
                } catch (Exception ex) {
                    skipped++;
                    api.logging().logToError("Traffic Importer: session #" + id + " skipped: " + ex.getMessage());
                }
            }
        }
        return new LoadedFile(file, sessions, skipped);
    }

    // ----------------------------------------------------------- SAZ save
    /** Write all of a file's sessions to a new "<base>_N.saz" next to the original. */
    private File saveAsNewSaz(LoadedFile lf) throws Exception {
        File dir = lf.source.getAbsoluteFile().getParentFile();
        String base = lf.name.replaceFirst("(?i)\\.(saz|har|flows?|mitm)$", "");
        File out;
        int n = 1;
        do {
            out = new File(dir, base + "_" + n + ".saz");
            n++;
        } while (out.exists());
        writeSaz(out, lf.sessions);
        return out;
    }

    private static void writeSaz(File out, List<Session> sessions) throws Exception {
        try (ZipOutputStream zos = new ZipOutputStream(new FileOutputStream(out))) {
            putEntry(zos, "[Content_Types].xml", CONTENT_TYPES.getBytes(StandardCharsets.UTF_8));
            StringBuilder index = new StringBuilder(INDEX_HEADER);
            int i = 0;
            for (Session s : sessions) {
                int num = ++i;
                byte[] reqRaw = absoluteFormRequest(s.request);
                byte[] respRaw = (s.response != null)
                        ? s.response.toByteArray().getBytes() : new byte[0];
                putEntry(zos, "raw/" + num + "_c.txt", reqRaw);
                putEntry(zos, "raw/" + num + "_s.txt", respRaw);
                putEntry(zos, "raw/" + num + "_m.xml",
                        sessionMetadata(num).getBytes(StandardCharsets.UTF_8));
                index.append("<tr><td><a href='raw/").append(num).append("_c.txt'>C</a> ")
                        .append("<a href='raw/").append(num).append("_s.txt'>S</a></td>")
                        .append("<td>").append(num).append("</td>")
                        .append("<td>").append(s.status == 0 ? "" : s.status).append("</td>")
                        .append("<td>").append(escapeHtml(s.host)).append("</td>")
                        .append("<td>").append(escapeHtml(s.url)).append("</td></tr>");
            }
            index.append(INDEX_FOOTER);
            putEntry(zos, "_index.htm", index.toString().getBytes(StandardCharsets.UTF_8));
        }
    }

    private static void putEntry(ZipOutputStream zos, String name, byte[] data) throws Exception {
        zos.putNextEntry(new ZipEntry(name));
        zos.write(data);
        zos.closeEntry();
    }

    /**
     * Rewrite the request line to absolute form (GET https://host/path HTTP/1.1) so the
     * scheme survives a round-trip (origin-form would otherwise be re-read as HTTPS).
     */
    private static byte[] absoluteFormRequest(HttpRequest request) {
        byte[] raw = request.toByteArray().getBytes();
        int eol = indexOf(raw, new byte[]{'\r', '\n'}, 0);
        if (eol < 0) {
            eol = indexOf(raw, new byte[]{'\n'}, 0);
        }
        if (eol < 0) {
            return raw; // no line break; leave as-is
        }
        String firstLine = new String(raw, 0, eol, StandardCharsets.ISO_8859_1);
        int sp1 = firstLine.indexOf(' ');
        int sp2 = firstLine.lastIndexOf(' ');
        if (sp1 <= 0 || sp2 <= sp1) {
            return raw;
        }
        String method = firstLine.substring(0, sp1);
        String target = firstLine.substring(sp1 + 1, sp2);
        String version = firstLine.substring(sp2 + 1);
        if (!target.regionMatches(true, 0, "http://", 0, 7)
                && !target.regionMatches(true, 0, "https://", 0, 8)) {
            HttpService svc = request.httpService();
            int defPort = svc.secure() ? 443 : 80;
            String authority = (svc.port() == defPort) ? svc.host() : svc.host() + ":" + svc.port();
            target = (svc.secure() ? "https://" : "http://") + authority + target;
        }
        byte[] newLine = (method + " " + target + " " + version).getBytes(StandardCharsets.ISO_8859_1);
        byte[] rest = new byte[raw.length - eol];
        System.arraycopy(raw, eol, rest, 0, rest.length);
        byte[] result = new byte[newLine.length + rest.length];
        System.arraycopy(newLine, 0, result, 0, newLine.length);
        System.arraycopy(rest, 0, result, newLine.length, rest.length);
        return result;
    }

    private static String sessionMetadata(int sid) {
        String now = java.time.OffsetDateTime.now().toString();
        return "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
                + "<Session SID=\"" + sid + "\" BitFlags=\"0\">\r\n"
                + "  <SessionTimers ClientBeginRequest=\"" + now + "\" ClientDoneResponse=\"" + now + "\" />\r\n"
                + "  <PipeInfo />\r\n"
                + "  <SessionFlags>\r\n"
                + "    <SessionFlag N=\"x-clientip\" V=\"127.0.0.1\" />\r\n"
                + "  </SessionFlags>\r\n"
                + "</Session>\r\n";
    }

    private static String escapeHtml(String s) {
        if (s == null) {
            return "";
        }
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private static final String CONTENT_TYPES =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n"
            + "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\r\n"
            + "<Default Extension=\"htm\" ContentType=\"text/html\" />\r\n"
            + "<Default Extension=\"xml\" ContentType=\"application/xml\" />\r\n"
            + "<Default Extension=\"txt\" ContentType=\"text/plain\" />\r\n"
            + "</Types>";

    private static final String INDEX_HEADER =
            "<html><head><meta charset=\"utf-8\"><style>body,td,th{font-family:sans-serif;font-size:11px;}"
            + "</style></head><body><table><thead><tr><th>&nbsp;</th><th>#</th><th>Result</th>"
            + "<th>Host</th><th>URL</th></tr></thead><tbody>";

    private static final String INDEX_FOOTER = "</tbody></table></body></html>";

    // -------------------------------------------------------- data model
    private static final class LoadedFile {
        final File source;
        final String name;
        final List<Session> sessions;
        final int skipped;
        boolean dirty; // true once replay logs have been added

        LoadedFile(File source, List<Session> sessions, int skipped) {
            this.source = source;
            this.name = source.getName();
            this.sessions = sessions;
            this.skipped = skipped;
        }

        @Override
        public String toString() {
            return name + "  (" + sessions.size() + ")" + (dirty ? " *" : "");
        }
    }

    private static final class Session {
        final String id;
        final HttpRequest request;
        final HttpResponse response;
        final String method;
        final String host;
        final String url;
        final int status;
        final int length;
        final String mime;
        final String params; // "✓" if the request carries query/body params
        final boolean tls;
        final String ext;    // file extension from the URL path
        final String title;  // <title> of an HTML response
        final String cookies; // Set-Cookie names from the response
        String source; // name of the file this session was loaded from
        Color highlight; // row highlight colour, or null for none

        Session(String id, HttpRequest request, HttpResponse response) {
            this.id = id;
            this.request = request;
            this.response = response;
            this.method = request.method();
            this.host = request.httpService().host();
            this.url = request.path();
            this.tls = request.httpService().secure();
            this.params = hasParams(request) ? "✓" : "";
            this.ext = extensionOf(this.url);
            if (response != null) {
                this.status = response.statusCode() & 0xFFFF;
                this.length = response.body().length();
                this.mime = response.statedMimeType() != null ? response.statedMimeType().name() : "";
                this.title = titleOf(response);
                this.cookies = cookiesOf(response);
            } else {
                this.status = 0;
                this.length = 0;
                this.mime = "";
                this.title = "";
                this.cookies = "";
            }
        }
    }

    private static boolean hasParams(HttpRequest request) {
        try {
            for (burp.api.montoya.http.message.params.ParsedHttpParameter p : request.parameters()) {
                if (p.type() != burp.api.montoya.http.message.params.HttpParameterType.COOKIE) {
                    return true; // query or body parameter present (cookies shown separately)
                }
            }
        } catch (Exception ignore) {
            // some malformed requests can't be parsed for params
        }
        return false;
    }

    private static String extensionOf(String url) {
        if (url == null) {
            return "";
        }
        String path = url;
        int q = path.indexOf('?');
        if (q >= 0) {
            path = path.substring(0, q);
        }
        int slash = path.lastIndexOf('/');
        String last = (slash >= 0) ? path.substring(slash + 1) : path;
        int dot = last.lastIndexOf('.');
        if (dot <= 0 || dot == last.length() - 1) {
            return "";
        }
        String ext = last.substring(dot + 1);
        // plausible extension only: short, alphanumeric, not all digits (avoids version strings)
        return (ext.matches("[A-Za-z0-9]{1,8}") && !ext.matches("\\d+")) ? ext : "";
    }

    private static String titleOf(HttpResponse response) {
        try {
            String mime = response.statedMimeType() != null ? response.statedMimeType().name() : "";
            String inferred = response.inferredMimeType() != null ? response.inferredMimeType().name() : "";
            if (!mime.contains("HTML") && !inferred.contains("HTML")) {
                return "";
            }
            // Decode the raw body with the response's declared charset (bodyToString()
            // guesses wrong and mangles UTF-8). The <title> is in <head>, so only the
            // first chunk is needed.
            byte[] body = response.body().getBytes();
            int limit = Math.min(body.length, 65536);
            String text = new String(body, 0, limit, charsetOf(response));
            Matcher m = TITLE_PAT.matcher(text);
            if (m.find()) {
                return m.group(1).replaceAll("\\s+", " ").trim();
            }
        } catch (Exception ignore) {
            // body not decodable as text
        }
        return "";
    }

    /** Charset from the response's Content-Type header, defaulting to UTF-8. */
    private static Charset charsetOf(HttpResponse response) {
        try {
            for (HttpHeader h : response.headers()) {
                if (h.name().equalsIgnoreCase("Content-Type")) {
                    Matcher m = CHARSET_PAT.matcher(h.value());
                    if (m.find()) {
                        String name = m.group(1).replace("\"", "").replace("'", "").trim();
                        if (Charset.isSupported(name)) {
                            return Charset.forName(name);
                        }
                    }
                }
            }
        } catch (Exception ignore) {
            // fall through to default
        }
        return StandardCharsets.UTF_8;
    }

    private static String cookiesOf(HttpResponse response) {
        StringBuilder sb = new StringBuilder();
        try {
            for (HttpHeader h : response.headers()) {
                if (h.name().equalsIgnoreCase("Set-Cookie")) {
                    String v = h.value();
                    int eq = v.indexOf('=');
                    String name = (eq > 0) ? v.substring(0, eq).trim() : v.trim();
                    if (!name.isEmpty()) {
                        if (sb.length() > 0) {
                            sb.append("; ");
                        }
                        sb.append(name);
                    }
                }
            }
        } catch (Exception ignore) {
            // no parseable headers
        }
        return sb.toString();
    }

    private static final Pattern TITLE_PAT =
            Pattern.compile("<title[^>]*>(.*?)</title>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern CHARSET_PAT =
            Pattern.compile("charset\\s*=\\s*([A-Za-z0-9_.:\"'-]+)", Pattern.CASE_INSENSITIVE);

    private static final class SessionTableModel extends AbstractTableModel {
        private final String[] cols = {"#", "Host", "Method", "URL", "Params",
                "Status", "Length", "MIME", "Extension", "Title", "TLS", "Cookies"};
        private List<Session> sessions = new ArrayList<>();

        void setSessions(List<Session> sessions) {
            this.sessions = sessions;
            fireTableDataChanged();
        }

        void rowInserted(int row) {
            if (row >= 0) {
                fireTableRowsInserted(row, row);
            }
        }

        Session getSession(int row) {
            return (row >= 0 && row < sessions.size()) ? sessions.get(row) : null;
        }

        @Override
        public int getRowCount() {
            return sessions.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int c) {
            return cols[c];
        }

        @Override
        public Class<?> getColumnClass(int c) {
            return (c == 5 || c == 6) ? Integer.class : String.class; // Status, Length
        }

        @Override
        public Object getValueAt(int row, int c) {
            Session s = sessions.get(row);
            switch (c) {
                case 0: return s.id;
                case 1: return s.host;
                case 2: return s.method;
                case 3: return s.url;
                case 4: return s.params;
                case 5: return s.status == 0 ? null : s.status;
                case 6: return s.length;
                case 7: return s.mime;
                case 8: return s.ext;
                case 9: return s.title;
                case 10: return s.tls ? "✓" : "";
                case 11: return s.cookies;
                default: return "";
            }
        }
    }

    // -------------------------------------------------------- SAZ parsing
    private static final class Parsed {
        final String host;
        final int port;
        final boolean secure;
        final byte[] request;

        Parsed(String host, int port, boolean secure, byte[] request) {
            this.host = host;
            this.port = port;
            this.secure = secure;
            this.request = request;
        }
    }

    static Parsed parseRequest(byte[] raw) {
        int sep = indexOf(raw, new byte[]{'\r', '\n', '\r', '\n'}, 0);
        String headerBlock;
        int bodyStart;
        String terminator;
        if (sep >= 0) {
            headerBlock = new String(raw, 0, sep, StandardCharsets.ISO_8859_1);
            bodyStart = sep + 4;
            terminator = "\r\n\r\n";
        } else {
            int sep2 = indexOf(raw, new byte[]{'\n', '\n'}, 0);
            if (sep2 >= 0) {
                headerBlock = new String(raw, 0, sep2, StandardCharsets.ISO_8859_1);
                bodyStart = sep2 + 2;
                terminator = "\n\n";
            } else {
                headerBlock = new String(raw, StandardCharsets.ISO_8859_1);
                bodyStart = raw.length;
                terminator = "";
            }
        }
        byte[] body = new byte[raw.length - bodyStart];
        System.arraycopy(raw, bodyStart, body, 0, body.length);

        String lineSep = headerBlock.contains("\r\n") ? "\r\n" : "\n";
        String[] lines = headerBlock.split(Pattern.quote(lineSep), -1);
        String requestLine = lines[0];
        String[] parts = requestLine.split(" ");
        if (parts.length < 3) {
            throw new IllegalArgumentException("bad request line: " + requestLine);
        }
        String method = parts[0];
        String target = parts[1];
        String version = parts[2];

        String hostHeader = null;
        for (int i = 1; i < lines.length; i++) {
            String ln = lines[i];
            if (ln.length() >= 5 && ln.substring(0, 5).equalsIgnoreCase("host:")) {
                hostHeader = ln.substring(5).trim();
                break;
            }
        }

        String host;
        int port;
        boolean secure;
        String newTarget = target;

        Matcher m = ABSOLUTE_URI.matcher(target);
        if (m.matches()) {
            secure = m.group(1).equalsIgnoreCase("https");
            String authority = m.group(2);
            newTarget = (m.group(3) != null) ? m.group(3) : "/";
            host = authorityHost(authority);
            port = authorityPort(authority, secure ? 443 : 80);
        } else {
            if (hostHeader == null) {
                throw new IllegalArgumentException("origin-form request with no Host header");
            }
            host = authorityHost(hostHeader);
            port = authorityPort(hostHeader, -1);
            if (port == -1) {
                secure = true;
                port = 443;
            } else {
                secure = (port == 443);
            }
        }
        if (host == null || host.isEmpty()) {
            throw new IllegalArgumentException("could not determine host");
        }

        StringBuilder sb = new StringBuilder(method + " " + newTarget + " " + version);
        for (int i = 1; i < lines.length; i++) {
            sb.append(lineSep).append(lines[i]);
        }
        byte[] newHeader = sb.toString().getBytes(StandardCharsets.ISO_8859_1);
        byte[] termBytes = terminator.getBytes(StandardCharsets.ISO_8859_1);
        byte[] out = new byte[newHeader.length + termBytes.length + body.length];
        System.arraycopy(newHeader, 0, out, 0, newHeader.length);
        System.arraycopy(termBytes, 0, out, newHeader.length, termBytes.length);
        System.arraycopy(body, 0, out, newHeader.length + termBytes.length, body.length);
        return new Parsed(host, port, secure, out);
    }

    private static String authorityHost(String authority) {
        authority = authority.trim();
        if (authority.startsWith("[") && authority.contains("]")) {
            return authority.substring(0, authority.indexOf(']') + 1);
        }
        int colon = authority.lastIndexOf(':');
        if (colon >= 0 && authority.substring(colon + 1).matches("\\d+")) {
            return authority.substring(0, colon);
        }
        return authority;
    }

    private static int authorityPort(String authority, int defaultPort) {
        authority = authority.trim();
        if (authority.startsWith("[") && authority.contains("]")) {
            int rb = authority.indexOf(']');
            String rest = authority.substring(rb + 1);
            if (rest.startsWith(":")) {
                return parseInt(rest.substring(1), defaultPort);
            }
            return defaultPort;
        }
        int colon = authority.lastIndexOf(':');
        if (colon >= 0) {
            return parseInt(authority.substring(colon + 1), defaultPort);
        }
        return defaultPort;
    }

    private static int parseInt(String s, int fallback) {
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    // ---------------------------------------------------------- utilities
    private static int compareSessionId(String a, String b) {
        long na = numeric(a);
        long nb = numeric(b);
        if (na != nb) {
            return Long.compare(na, nb);
        }
        // Same base id: order the original before its replays, then by replay number.
        long ra = replayNumber(a);
        long rb = replayNumber(b);
        if (ra != rb) {
            return Long.compare(ra, rb);
        }
        return a.compareTo(b);
    }

    /** Leading integer of an id ("42" -> 42, "42-R3" -> 42); MAX_VALUE if none. */
    private static long numeric(String s) {
        int i = 0;
        while (i < s.length() && s.charAt(i) >= '0' && s.charAt(i) <= '9') {
            i++;
        }
        if (i == 0) {
            return Long.MAX_VALUE;
        }
        try {
            return Long.parseLong(s.substring(0, i));
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE;
        }
    }

    /** Replay suffix number ("42-R3" -> 3); -1 for an original (no "-R"). */
    private static long replayNumber(String s) {
        int idx = s.indexOf("-R");
        if (idx < 0) {
            return -1;
        }
        try {
            return Long.parseLong(s.substring(idx + 2));
        } catch (NumberFormatException e) {
            return Long.MAX_VALUE;
        }
    }

    private static byte[] readAll(ZipFile zf, ZipEntry entry) throws Exception {
        try (InputStream in = zf.getInputStream(entry)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) != -1) {
                bos.write(buf, 0, n);
            }
            return bos.toByteArray();
        }
    }

    private static int indexOf(byte[] data, byte[] pat, int from) {
        outer:
        for (int i = Math.max(0, from); i <= data.length - pat.length; i++) {
            for (int j = 0; j < pat.length; j++) {
                if (data[i + j] != pat[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    // ------------------------------------------------- shared session build
    private Session buildSession(String id, String host, int port, boolean secure,
                                 byte[] reqBytes, byte[] respBytes) {
        HttpService service = HttpService.httpService(host, port, secure);
        HttpRequest request = HttpRequest.httpRequest(service, ByteArray.byteArray(reqBytes));
        HttpResponse response = null;
        if (respBytes != null && respBytes.length > 0) {
            response = HttpResponse.httpResponse(ByteArray.byteArray(respBytes));
        }
        return new Session(id, request, response);
    }

    private static boolean isSupported(File f) {
        if (!f.isFile()) {
            return false;
        }
        String n = f.getName().toLowerCase();
        return n.endsWith(".saz") || n.endsWith(".har") || n.endsWith(".flow")
                || n.endsWith(".flows") || n.endsWith(".mitm");
    }

    private static byte[] readAllFile(File f) throws Exception {
        return java.nio.file.Files.readAllBytes(f.toPath());
    }

    /** Build a raw HTTP/1.1 message from a start line, header pairs, and a body. */
    private static byte[] buildHttpMessage(String startLine, List<String[]> headers, byte[] body) {
        StringBuilder sb = new StringBuilder();
        sb.append(startLine).append("\r\n");
        for (String[] h : headers) {
            sb.append(h[0]).append(": ").append(h[1]).append("\r\n");
        }
        sb.append("\r\n");
        // UTF-8 so non-ASCII header values (e.g. Japanese) survive; ASCII is identical.
        // The body is appended as raw bytes untouched, so any charset there is preserved.
        byte[] head = sb.toString().getBytes(StandardCharsets.UTF_8);
        if (body == null) {
            body = new byte[0];
        }
        byte[] out = new byte[head.length + body.length];
        System.arraycopy(head, 0, out, 0, head.length);
        System.arraycopy(body, 0, out, head.length, body.length);
        return out;
    }

    // ------------------------------------------------------------ HAR load
    private LoadedFile parseHar(File file) throws Exception {
        byte[] raw = readAllFile(file);
        String text = new String(raw, StandardCharsets.UTF_8);
        Object root = new Json(text).parse();
        Object entriesO = get(get(root, "log"), "entries");
        List<Session> sessions = new ArrayList<>();
        int skipped = 0;
        if (entriesO instanceof List) {
            int i = 0;
            for (Object entryO : (List<?>) entriesO) {
                String id = String.valueOf(++i);
                try {
                    sessions.add(harEntryToSession(id, entryO));
                } catch (Exception ex) {
                    skipped++;
                    api.logging().logToError("Traffic Importer: HAR entry #" + id + " skipped: " + ex.getMessage());
                }
            }
        }
        return new LoadedFile(file, sessions, skipped);
    }

    private Session harEntryToSession(String id, Object entryO) throws Exception {
        Object reqO = get(entryO, "request");
        Object respO = get(entryO, "response");
        if (reqO == null) {
            throw new IllegalArgumentException("entry has no request");
        }
        String method = str(get(reqO, "method"), "GET");
        String url = str(get(reqO, "url"), null);
        if (url == null) {
            throw new IllegalArgumentException("entry has no url");
        }
        String[] parts = splitUrl(url);
        String scheme = parts[0];
        boolean secure = scheme.equals("https");
        String host = parts[1];
        int port = parts[2].isEmpty() ? (secure ? 443 : 80) : Integer.parseInt(parts[2]);
        String path = parts[3];
        int defPort = secure ? 443 : 80;
        String hostAuthority = (port == defPort) ? host : host + ":" + port;

        List<String[]> reqHeaders = harHeaders(get(reqO, "headers"));
        byte[] reqBody = harRequestBody(get(reqO, "postData"));
        if (reqBody.length > 0) {
            // harRequestBody emits UTF-8, so keep the Content-Type charset in step.
            rewriteCharsetToUtf8(reqHeaders);
        }
        byte[] reqBytes = buildHttpMessage(method + " " + path + " HTTP/1.1",
                harNormalize(reqHeaders, hostAuthority, reqBody.length, true), reqBody);

        byte[] respBytes = null;
        if (respO != null) {
            long status = longVal(get(respO, "status"), 0);
            if (status != 0) {
                String reason = str(get(respO, "statusText"), "");
                List<String[]> respHeaders = harHeaders(get(respO, "headers"));
                Object content = get(respO, "content");
                boolean base64 = "base64".equalsIgnoreCase(str(get(content, "encoding"), null));
                byte[] respBody = harResponseBody(content);
                if (!base64 && respBody.length > 0) {
                    // Text body was re-encoded to UTF-8; align the declared charset so
                    // the title column and Burp's renderer don't mis-decode it.
                    rewriteCharsetToUtf8(respHeaders);
                }
                respBytes = buildHttpMessage(
                        "HTTP/1.1 " + status + (reason.isEmpty() ? "" : " " + reason),
                        harNormalize(respHeaders, null, respBody.length, false), respBody);
            }
        }
        return buildSession(id, host, port, secure, reqBytes, respBytes);
    }

    private static List<String[]> harHeaders(Object headersO) {
        List<String[]> out = new ArrayList<>();
        if (headersO instanceof List) {
            for (Object h : (List<?>) headersO) {
                String n = str(get(h, "name"), null);
                String v = str(get(h, "value"), "");
                if (n == null || n.isEmpty() || n.startsWith(":")) {
                    continue; // skip blanks and HTTP/2 pseudo-headers
                }
                out.add(new String[]{n, v});
            }
        }
        return out;
    }

    private static byte[] harRequestBody(Object postDataO) {
        if (postDataO == null) {
            return new byte[0];
        }
        String text = str(get(postDataO, "text"), null);
        if (text != null) {
            return text.getBytes(StandardCharsets.UTF_8);
        }
        Object paramsO = get(postDataO, "params");
        if (paramsO instanceof List) {
            StringBuilder sb = new StringBuilder();
            for (Object p : (List<?>) paramsO) {
                if (sb.length() > 0) {
                    sb.append('&');
                }
                sb.append(str(get(p, "name"), "")).append('=').append(str(get(p, "value"), ""));
            }
            return sb.toString().getBytes(StandardCharsets.UTF_8);
        }
        return new byte[0];
    }

    private static byte[] harResponseBody(Object contentO) {
        if (contentO == null) {
            return new byte[0];
        }
        String text = str(get(contentO, "text"), null);
        if (text == null) {
            return new byte[0];
        }
        if ("base64".equalsIgnoreCase(str(get(contentO, "encoding"), null))) {
            try {
                return Base64.getDecoder().decode(text);
            } catch (IllegalArgumentException e) {
                return text.getBytes(StandardCharsets.UTF_8);
            }
        }
        return text.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * HAR bodies are stored already-decoded, so drop length/encoding headers that
     * would no longer match and recompute Content-Length for clean rendering.
     */
    private static List<String[]> harNormalize(List<String[]> headers, String hostAuthority,
                                               int bodyLen, boolean isRequest) {
        List<String[]> out = new ArrayList<>();
        boolean hasHost = false;
        for (String[] h : headers) {
            String n = h[0];
            if (n.equalsIgnoreCase("Content-Length")
                    || n.equalsIgnoreCase("Content-Encoding")
                    || n.equalsIgnoreCase("Transfer-Encoding")) {
                continue;
            }
            if (n.equalsIgnoreCase("Host")) {
                hasHost = true;
            }
            out.add(h);
        }
        if (isRequest && !hasHost && hostAuthority != null) {
            out.add(0, new String[]{"Host", hostAuthority});
        }
        if (bodyLen > 0) {
            out.add(new String[]{"Content-Length", String.valueOf(bodyLen)});
        }
        return out;
    }

    /** Replace the charset token of any Content-Type header with utf-8 (in place). */
    private static void rewriteCharsetToUtf8(List<String[]> headers) {
        for (String[] h : headers) {
            if (h[0].equalsIgnoreCase("Content-Type")) {
                Matcher m = CHARSET_PAT.matcher(h[1]);
                if (m.find() && !m.group(1).equalsIgnoreCase("utf-8")) {
                    h[1] = h[1].substring(0, m.start(1)) + "utf-8" + h[1].substring(m.end(1));
                }
            }
        }
    }

    /** {scheme, host, portOrEmpty, pathWithQuery} from an absolute URL (lenient). */
    private static String[] splitUrl(String url) {
        Matcher m = Pattern.compile("^(https?)://([^/?#]+)([^#]*)?", Pattern.CASE_INSENSITIVE).matcher(url);
        if (!m.find()) {
            throw new IllegalArgumentException("not an absolute http(s) url: " + url);
        }
        String scheme = m.group(1).toLowerCase();
        String authority = m.group(2);
        String rest = m.group(3);
        if (rest == null || rest.isEmpty()) {
            rest = "/";
        } else if (!rest.startsWith("/")) {
            rest = "/" + rest;
        }
        int at = authority.indexOf('@');
        if (at >= 0) {
            authority = authority.substring(at + 1); // strip userinfo
        }
        String host;
        String portStr = "";
        if (authority.startsWith("[")) { // IPv6 literal
            int rb = authority.indexOf(']');
            host = authority.substring(0, rb + 1);
            if (rb + 1 < authority.length() && authority.charAt(rb + 1) == ':') {
                portStr = authority.substring(rb + 2);
            }
        } else {
            int colon = authority.lastIndexOf(':');
            if (colon >= 0 && authority.substring(colon + 1).matches("\\d+")) {
                host = authority.substring(0, colon);
                portStr = authority.substring(colon + 1);
            } else {
                host = authority;
            }
        }
        return new String[]{scheme, host, portStr, rest};
    }

    // ------------------------------------------------------ mitmproxy load
    private LoadedFile parseMitm(File file) throws Exception {
        byte[] raw = readAllFile(file);
        List<Session> sessions = new ArrayList<>();
        int skipped = 0;
        int[] pos = {0};
        int idx = 0;
        while (pos[0] < raw.length) {
            byte b = raw[pos[0]];
            if (b == '\n' || b == '\r' || b == ' ') { // tolerate stray separators
                pos[0]++;
                continue;
            }
            String id = String.valueOf(++idx);
            Object flow;
            try {
                flow = Tnet.parse(raw, pos);
            } catch (Exception ex) {
                api.logging().logToError("Traffic Importer: mitmproxy stream ended at flow #" + id + ": " + ex.getMessage());
                break;
            }
            try {
                Session s = mitmFlowToSession(id, flow);
                if (s != null) {
                    sessions.add(s);
                } else {
                    skipped++;
                }
            } catch (Exception ex) {
                skipped++;
                api.logging().logToError("Traffic Importer: mitmproxy flow #" + id + " skipped: " + ex.getMessage());
            }
        }
        if (sessions.isEmpty() && skipped == 0) {
            throw new IllegalArgumentException("no mitmproxy flows found (is this a mitmproxy dump?)");
        }
        return new LoadedFile(file, sessions, skipped);
    }

    private Session mitmFlowToSession(String id, Object flowO) throws Exception {
        String type = str(get(flowO, "type"), "http");
        Object reqO = get(flowO, "request");
        if (!"http".equalsIgnoreCase(type) || reqO == null) {
            return null; // skip tcp / udp / dns / websocket-only flows
        }
        long portL = longVal(get(reqO, "port"), -1);
        String scheme = str(get(reqO, "scheme"), null);
        boolean secure;
        int port;
        if (scheme != null && !scheme.isEmpty()) {
            secure = scheme.equalsIgnoreCase("https");
            port = portL > 0 ? (int) portL : (secure ? 443 : 80);
        } else if (portL > 0) {
            port = (int) portL;
            secure = (port == 443);
        } else {
            secure = true;
            port = 443;
        }

        String host = str(get(reqO, "host"), null);
        if (host == null || host.isEmpty()) {
            host = str(get(reqO, "authority"), null);
            if (host != null && host.contains(":")) {
                host = host.substring(0, host.indexOf(':'));
            }
            if (host == null || host.isEmpty()) {
                throw new IllegalArgumentException("flow has no host");
            }
        }

        String method = str(get(reqO, "method"), "GET");
        String path = str(get(reqO, "path"), "/");
        List<String[]> reqHeaders = mitmHeaders(get(reqO, "headers"));
        ensureHost(reqHeaders, host, port, secure);
        byte[] reqBody = bytesVal(get(reqO, "content"));
        byte[] reqBytes = buildHttpMessage(method + " " + path + " HTTP/1.1", reqHeaders, reqBody);

        byte[] respBytes = null;
        Object respO = get(flowO, "response");
        if (respO != null) {
            long statusCode = longVal(get(respO, "status_code"), 0);
            String reason = str(get(respO, "reason"), "");
            List<String[]> respHeaders = mitmHeaders(get(respO, "headers"));
            byte[] respBody = bytesVal(get(respO, "content"));
            respBytes = buildHttpMessage(
                    "HTTP/1.1 " + statusCode + (reason.isEmpty() ? "" : " " + reason),
                    respHeaders, respBody);
        }
        return buildSession(id, host, port, secure, reqBytes, respBytes);
    }

    private static List<String[]> mitmHeaders(Object headersO) {
        List<String[]> out = new ArrayList<>();
        if (headersO instanceof List) {
            for (Object pair : (List<?>) headersO) {
                if (pair instanceof List && ((List<?>) pair).size() >= 2) {
                    List<?> p = (List<?>) pair;
                    String n = str(p.get(0), "");
                    String v = str(p.get(1), "");
                    if (n.isEmpty() || n.startsWith(":")) {
                        continue;
                    }
                    out.add(new String[]{n, v});
                }
            }
        }
        return out;
    }

    private static void ensureHost(List<String[]> headers, String host, int port, boolean secure) {
        for (String[] h : headers) {
            if (h[0].equalsIgnoreCase("Host")) {
                return;
            }
        }
        int defPort = secure ? 443 : 80;
        String auth = (port == defPort) ? host : host + ":" + port;
        headers.add(0, new String[]{"Host", auth});
    }

    // --------------------------------------------------- generic accessors
    @SuppressWarnings("unchecked")
    private static Object get(Object map, String key) {
        return (map instanceof Map) ? ((Map<String, Object>) map).get(key) : null;
    }

    private static String str(Object o, String dflt) {
        if (o == null) {
            return dflt;
        }
        if (o instanceof String) {
            return (String) o;
        }
        if (o instanceof byte[]) {
            return new String((byte[]) o, StandardCharsets.UTF_8);
        }
        return String.valueOf(o);
    }

    private static long longVal(Object o, long dflt) {
        if (o instanceof Number) {
            return ((Number) o).longValue();
        }
        if (o instanceof String) {
            try {
                return Long.parseLong(((String) o).trim());
            } catch (NumberFormatException e) {
                return dflt;
            }
        }
        return dflt;
    }

    private static byte[] bytesVal(Object o) {
        if (o instanceof byte[]) {
            return (byte[]) o;
        }
        if (o instanceof String) {
            return ((String) o).getBytes(StandardCharsets.UTF_8);
        }
        return new byte[0];
    }

    private static int indexOfByte(byte[] data, byte b, int from) {
        for (int i = from; i < data.length; i++) {
            if (data[i] == b) {
                return i;
            }
        }
        return -1;
    }

    // ---------------------------------------------- minimal JSON parser (HAR)
    private static final class Json {
        private final String s;
        private int i;

        Json(String s) {
            this.s = s;
        }

        Object parse() {
            Object v = value();
            return v;
        }

        private Object value() {
            skipWs();
            char c = s.charAt(i);
            switch (c) {
                case '{': return object();
                case '[': return array();
                case '"': return string();
                case 't': expect("true"); return Boolean.TRUE;
                case 'f': expect("false"); return Boolean.FALSE;
                case 'n': expect("null"); return null;
                default: return number();
            }
        }

        private Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            i++; // consume '{'
            skipWs();
            if (s.charAt(i) == '}') {
                i++;
                return m;
            }
            while (true) {
                skipWs();
                String key = string();
                skipWs();
                if (s.charAt(i) != ':') {
                    throw new IllegalStateException("expected ':' at " + i);
                }
                i++;
                m.put(key, value());
                skipWs();
                char c = s.charAt(i++);
                if (c == ',') {
                    continue;
                }
                if (c == '}') {
                    break;
                }
                throw new IllegalStateException("expected ',' or '}' at " + (i - 1));
            }
            return m;
        }

        private List<Object> array() {
            List<Object> list = new ArrayList<>();
            i++; // consume '['
            skipWs();
            if (s.charAt(i) == ']') {
                i++;
                return list;
            }
            while (true) {
                list.add(value());
                skipWs();
                char c = s.charAt(i++);
                if (c == ',') {
                    continue;
                }
                if (c == ']') {
                    break;
                }
                throw new IllegalStateException("expected ',' or ']' at " + (i - 1));
            }
            return list;
        }

        private String string() {
            skipWs();
            if (s.charAt(i) != '"') {
                throw new IllegalStateException("expected string at " + i);
            }
            i++;
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = s.charAt(i++);
                if (c == '"') {
                    break;
                }
                if (c == '\\') {
                    char e = s.charAt(i++);
                    switch (e) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'u':
                            sb.append((char) Integer.parseInt(s.substring(i, i + 4), 16));
                            i += 4;
                            break;
                        default: sb.append(e);
                    }
                } else {
                    sb.append(c);
                }
            }
            return sb.toString();
        }

        private Object number() {
            int start = i;
            while (i < s.length() && "+-0123456789.eE".indexOf(s.charAt(i)) >= 0) {
                i++;
            }
            String num = s.substring(start, i);
            if (num.isEmpty()) {
                throw new IllegalStateException("invalid token at " + start);
            }
            if (num.indexOf('.') < 0 && num.indexOf('e') < 0 && num.indexOf('E') < 0) {
                try {
                    return Long.parseLong(num);
                } catch (NumberFormatException e) {
                    return Double.parseDouble(num);
                }
            }
            return Double.parseDouble(num);
        }

        private void expect(String lit) {
            if (!s.regionMatches(i, lit, 0, lit.length())) {
                throw new IllegalStateException("expected '" + lit + "' at " + i);
            }
            i += lit.length();
        }

        private void skipWs() {
            while (i < s.length()) {
                char c = s.charAt(i);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    i++;
                } else {
                    break;
                }
            }
        }
    }

    // -------------------------------- tnetstring parser (mitmproxy .flow dump)
    private static final class Tnet {
        static Object parse(byte[] buf, int[] pos) {
            int colon = indexOfByte(buf, (byte) ':', pos[0]);
            if (colon < 0) {
                throw new IllegalStateException("no tnetstring length prefix");
            }
            int len = 0;
            for (int k = pos[0]; k < colon; k++) {
                byte b = buf[k];
                if (b < '0' || b > '9') {
                    throw new IllegalStateException("bad tnetstring length");
                }
                len = len * 10 + (b - '0');
            }
            int payloadStart = colon + 1;
            int payloadEnd = payloadStart + len;
            if (payloadEnd >= buf.length) {
                throw new IllegalStateException("truncated tnetstring payload");
            }
            char type = (char) buf[payloadEnd];
            pos[0] = payloadEnd + 1;
            switch (type) {
                case ',': { // bytes
                    byte[] b = new byte[len];
                    System.arraycopy(buf, payloadStart, b, 0, len);
                    return b;
                }
                case ';': // unicode string
                    return new String(buf, payloadStart, len, StandardCharsets.UTF_8);
                case '#': // integer
                    return Long.parseLong(new String(buf, payloadStart, len, StandardCharsets.ISO_8859_1).trim());
                case '^': // float
                    return Double.parseDouble(new String(buf, payloadStart, len, StandardCharsets.ISO_8859_1).trim());
                case '!': // boolean
                    return len == 4 && buf[payloadStart] == 't';
                case '~': // null
                    return null;
                case '}': { // dict
                    Map<String, Object> m = new LinkedHashMap<>();
                    int[] p = {payloadStart};
                    while (p[0] < payloadEnd) {
                        Object key = parse(buf, p);
                        Object val = parse(buf, p);
                        String k = (key instanceof byte[])
                                ? new String((byte[]) key, StandardCharsets.UTF_8) : String.valueOf(key);
                        m.put(k, val);
                    }
                    return m;
                }
                case ']': { // list
                    List<Object> list = new ArrayList<>();
                    int[] p = {payloadStart};
                    while (p[0] < payloadEnd) {
                        list.add(parse(buf, p));
                    }
                    return list;
                }
                default:
                    throw new IllegalStateException("unknown tnetstring type '" + type + "'");
            }
        }
    }
}
