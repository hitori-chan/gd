// Every type of the program as `gd export` writes it, read into an empty
// program of the same processor and compiler: how many there are, and those
// that came as another or not at all.
import bridge.work.TypeC;
import ghidra.program.database.ProgramDB;

List<DataType> types = new ArrayList<>();
for (var it = p.getDataTypeManager().getAllDataTypes(); it.hasNext(); ) {
    DataType t = it.next();
    if (t instanceof Composite || t instanceof ghidra.program.model.data.Enum || t instanceof FunctionDefinition || t instanceof TypeDef d && !d.isAutoNamed()) types.add(t);
}
Object us = new Object();
var spec = p.getLanguage().getCompilerSpecByID(p.getCompilerSpec().getCompilerSpecID());
ProgramDB empty = new ProgramDB("empty", p.getLanguage(), spec, us);
List<String> wrong = new ArrayList<>();
try {
    int all = empty.startTransaction("types");
    TypeC c = new TypeC(empty);
    for (String line : TypeC.definitions(types)) {
        try {
            if (c.create(line) == null) wrong.add("not read: " + line);
        } catch (Exception e) {
            wrong.add(e.getMessage() + ": " + line);
        }
    }
    for (DataType t : types) {
        DataType there = empty.getDataTypeManager().getDataType(t.getCategoryPath(), t.getName());
        String want = TypeC.definition(t), got = there == null ? "nothing" : TypeC.definition(there);
        if (!got.equals(want)) wrong.add(want + " came as " + got);
    }
    empty.endTransaction(all, false);
} finally {
    empty.release(us);
}
row("types", types.size(), "wrong", wrong)
