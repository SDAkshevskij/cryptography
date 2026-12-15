package cryptolab3;

public interface IRoundTransformation {
    byte[] transform(byte[] inputBlock, byte[] roundKey);
}
